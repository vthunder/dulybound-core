//! Asking a countersigner to sign a state (C2SP tlog-witness, `add-checkpoint`).
//!
//! The log sends the state it signed with a proof that it extends the last
//! state that countersigner signed; the countersigner answers with its
//! signature, or with the size it last signed when the log had it wrong.

use record_core::keys::{verifier, Verifier};
use record_core::Hash;
use signed_note::{Note, NoteSignature, NoteVerifier};
use tlog_witness::{parse_add_checkpoint_response, serialize_add_checkpoint_request};

/// A countersigner the log asks: where, and the key its signatures must
/// verify under.
#[derive(Clone)]
pub struct Witness {
    /// The submission prefix; `add-checkpoint` is appended.
    pub url: String,
    pub verifier: Verifier,
}

#[derive(Debug, thiserror::Error)]
pub enum WitnessError {
    #[error("the witness last signed size {0}, not the size sent")]
    Behind(u64),
    #[error("the witness refused: {0} {1}")]
    Refused(u16, String),
    #[error("no answer from the witness: {0}")]
    Unreachable(String),
    #[error("the witness's answer is not valid: {0}")]
    Invalid(String),
}

impl Witness {
    /// # Errors
    ///
    /// If `vkey` is not an ML-DSA-44 verifier key.
    pub fn new(url: &str, vkey: &str) -> Result<Self, signed_note::NoteError> {
        Ok(Self { url: url.trim_end_matches('/').to_owned(), verifier: verifier(vkey)? })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        self.verifier.name().as_str()
    }

    /// When the state was signed, by the log's word, that this countersigner
    /// signed last. `None` from one that does not say: only a gate does,
    /// and only to the log, which has its `token`. After that it signs no
    /// state from `now_ms` or before.
    ///
    /// # Errors
    ///
    /// If it does not answer.
    pub async fn last_signed(&self, http: &reqwest::Client, token: &str, now_ms: u64) -> Result<Option<u64>, WitnessError> {
        let down = |e: reqwest::Error| WitnessError::Unreachable(e.to_string());
        let res = http.get(format!("{}/v1/last?before={now_ms}", self.url)).bearer_auth(token).send().await.map_err(down)?;
        match res.status().as_u16() {
            200 => {
                let said: serde_json::Value = res.json().await.map_err(down)?;
                Ok(said["time_ms"].as_u64())
            }
            404 | 405 => Ok(None),
            s => Err(WitnessError::Refused(s, "asked when it last signed".into())),
        }
    }

    /// How many lines the state had that this countersigner signed last: it
    /// says so when it is asked to sign `note` as the first state it sees.
    /// If `note` is that, or it takes no such state, it signed none before.
    ///
    /// # Errors
    ///
    /// If it does not say.
    pub async fn last_size(&self, http: &reqwest::Client, note: &[u8], empty: bool) -> Result<u64, WitnessError> {
        match self.countersign(http, 0, &[], note).await {
            Ok(_) => Ok(0),
            Err(WitnessError::Behind(size)) => Ok(size),
            // One that signed something says its size before it looks at a
            // state without lines, which it may well not sign.
            Err(WitnessError::Refused(400 | 422, _)) if empty => Ok(0),
            Err(e) => Err(e),
        }
    }

    /// Asks for this countersigner's signature on `note`, the state the log
    /// signed, given the proof that it extends the state of `old_size`.
    /// The signature returned has been checked.
    ///
    /// # Errors
    ///
    /// [`WitnessError::Behind`] carries the size the witness last signed: ask
    /// again with the proof from there.
    pub async fn countersign(&self, http: &reqwest::Client, old_size: u64, proof: &[Hash], note: &[u8]) -> Result<NoteSignature, WitnessError> {
        let parsed = Note::from_bytes(note).map_err(|e| WitnessError::Invalid(e.to_string()))?;
        let body = serialize_add_checkpoint_request(old_size, proof, &parsed).map_err(|e| WitnessError::Invalid(e.to_string()))?;
        let res = http
            .post(format!("{}/add-checkpoint", self.url))
            .body(body)
            .send()
            .await
            .map_err(|e| WitnessError::Unreachable(e.to_string()))?;
        let status = res.status().as_u16();
        let text = res.bytes().await.map_err(|e| WitnessError::Unreachable(e.to_string()))?;
        match status {
            200 => {}
            409 => {
                let size = std::str::from_utf8(&text).ok().and_then(|s| s.trim().parse().ok());
                return size.map_or_else(|| Err(WitnessError::Invalid("a 409 without a size".into())), |s| Err(WitnessError::Behind(s)));
            }
            _ => return Err(WitnessError::Refused(status, String::from_utf8_lossy(&text).trim().to_owned())),
        }
        let sigs = parse_add_checkpoint_response(&text).map_err(|e| WitnessError::Invalid(e.to_string()))?;
        sigs.into_iter()
            .find(|s| s.id() == self.verifier.key_id() && s.name() == self.verifier.name() && self.verifier.verify(parsed.text(), s.signature()))
            .ok_or_else(|| WitnessError::Invalid("no valid signature under the witness's key".into()))
    }
}
