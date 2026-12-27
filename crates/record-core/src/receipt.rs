//! A receipt: proof that one line is in a state of the log that the log and
//! its countersigners signed. Checked offline, with no call to anyone.
//!
//! It has the shape of a standalone Merkle Tree Certificate: a place in the
//! log, a proof up to a signed state, and the signatures on that state. The
//! state is a C2SP checkpoint, a signed note carrying every signature.

use base64::prelude::*;
use serde::{Deserialize, Serialize};
use signed_note::{Note, NoteError, NoteVerifier, VerifierList};
use tlog_checkpoint::CheckpointText;
use tlog_core::{verify_inclusion_proof, Hash, TlogError};

use crate::keys::{verifier, Verifier};
use crate::line::{Kind, Line};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// The line's place in the log, from 0.
    pub index: u64,
    /// The line, base64.
    pub line: String,
    /// The proof from the line up to the state's root: hashes, base64.
    pub proof: Vec<String>,
    /// The signed state: a checkpoint note with its signatures.
    pub checkpoint: String,
}

/// How far apart the clocks of those who sign may be.
pub const CLOCKS_MS: u64 = 5 * 60 * 1000;

/// Whose signatures a receipt needs: the log's and every countersigner's.
#[derive(Clone)]
pub struct Trust {
    origin: String,
    countersigners: Vec<String>,
    signers: Vec<Verifier>,
}

#[derive(Debug, thiserror::Error)]
pub enum ReceiptError {
    #[error("a verifier key is not valid: {0}")]
    Key(NoteError),
    #[error("the receipt is not well formed: {0}")]
    Malformed(&'static str),
    #[error("the signed state is not valid: {0}")]
    State(NoteError),
    #[error("the signed state is for another log")]
    Origin,
    #[error("the signed state lacks the signature of {0}")]
    Unsigned(String),
    #[error("the line is not in the signed state: {0}")]
    Proof(TlogError),
    #[error("the line is dated after {0} signed the state it is in")]
    Time(String),
}

/// What a valid receipt establishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub index: u64,
    pub line: Line,
    /// The size of the signed state the line is proved in.
    pub state_size: u64,
    /// When each signer signed that state (UNIX milliseconds), by name.
    pub signed_at: Vec<(String, u64)>,
}

impl Trust {
    /// `log` is the log's verifier key (its name is the log's origin);
    /// `countersigners` are the others whose signature is required.
    ///
    /// # Errors
    ///
    /// If a key is not a valid ML-DSA-44 verifier key.
    pub fn new(log: &str, countersigners: &[&str]) -> Result<Self, ReceiptError> {
        let log = verifier(log).map_err(ReceiptError::Key)?;
        let origin = log.name().as_str().to_owned();
        let mut signers = vec![log];
        for c in countersigners {
            signers.push(verifier(c).map_err(ReceiptError::Key)?);
        }
        Ok(Self { origin, countersigners: countersigners.iter().map(|c| (*c).to_owned()).collect(), signers })
    }

    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Whether a countersigner (a gate) signed that it stamped `line`. With
    /// no countersigners there is nobody to ask, and every line passes.
    #[must_use]
    pub fn stamped(&self, line: &Line, signature: &[u8]) -> bool {
        self.countersigners.is_empty() || self.countersigners.iter().any(|c| crate::stamp::verify(c, line, signature))
    }

    /// The gate's answer about the lines that carry some tags, if a
    /// countersigner signed it and it answers `asked`. With no countersigners
    /// there is nobody to sign, and every such answer passes.
    #[must_use]
    pub fn found(&self, said: &crate::find::SignedAnswer, asked: &str) -> Option<crate::find::Found> {
        let signature = BASE64_STANDARD.decode(&said.signature).unwrap_or_default();
        let message = crate::find::message(&said.answer);
        if !self.countersigners.is_empty() && !self.countersigners.iter().any(|c| crate::stamp::signed(c, &message, &signature)) {
            return None;
        }
        serde_json::from_str(&said.answer).ok().filter(|f: &crate::find::Found| f.asked == asked)
    }

    /// Checks a signed state: every required signature is on it and valid,
    /// and it is this log's. Returns the state and when each signed it.
    ///
    /// # Errors
    ///
    /// Says which check failed.
    pub fn open_state(&self, checkpoint: &[u8]) -> Result<(CheckpointText, Vec<(String, u64)>), ReceiptError> {
        let note = Note::from_bytes(checkpoint).map_err(ReceiptError::State)?;
        let list = VerifierList::new(self.signers.iter().map(|v| Box::new(v.clone()) as Box<dyn NoteVerifier>).collect());
        let (verified, _) = note.verify(&list).map_err(ReceiptError::State)?;
        let mut signed_at = Vec::new();
        for v in &self.signers {
            let sig = verified
                .iter()
                .find(|s| s.id() == v.key_id() && s.name() == v.name())
                .ok_or_else(|| ReceiptError::Unsigned(v.name().as_str().to_owned()))?;
            let at = v.extract_timestamp_millis(sig.signature()).map_err(ReceiptError::State)?.unwrap_or(0);
            signed_at.push((v.name().as_str().to_owned(), at));
        }
        let text = CheckpointText::from_bytes(note.text()).map_err(|_| ReceiptError::Malformed("the state is not a checkpoint"))?;
        if text.origin() != self.origin {
            return Err(ReceiptError::Origin);
        }
        Ok((text, signed_at))
    }

    /// Checks a receipt.
    ///
    /// # Errors
    ///
    /// Says which check failed.
    pub fn verify(&self, r: &Receipt) -> Result<Verified, ReceiptError> {
        let bytes = BASE64_STANDARD.decode(&r.line).map_err(|_| ReceiptError::Malformed("the line is not base64"))?;
        let line = Line::from_bytes(&bytes).ok_or(ReceiptError::Malformed("not a line"))?;
        let mut proof = Vec::with_capacity(r.proof.len());
        for h in &r.proof {
            let b: [u8; 32] = BASE64_STANDARD
                .decode(h)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or(ReceiptError::Malformed("a proof hash is not 32 bytes of base64"))?;
            proof.push(Hash(b));
        }
        let (state, signed_at) = self.open_state(r.checkpoint.as_bytes())?;
        verify_inclusion_proof(&proof, state.size(), *state.hash(), r.index, line.leaf_hash()).map_err(ReceiptError::Proof)?;
        // Nobody signs a line before it is there. (How early it may be dated
        // only a countersigner that saw the states before can tell: the gate.)
        let late = |at: u64| at > 0 && line.time_ms > at.saturating_add(CLOCKS_MS);
        if let Some((who, _)) = signed_at.iter().find(|(_, at)| line.kind != Kind::Stamped && late(*at)) {
            return Err(ReceiptError::Time(who.clone()));
        }
        Ok(Verified { index: r.index, line, state_size: state.size(), signed_at })
    }
}
