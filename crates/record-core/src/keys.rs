//! The keys that sign the log's states: ML-DSA-44, as C2SP tlog-cosignature
//! and Merkle Tree Certificates define (`subtree/v1`).
//!
//! The log and each countersigner hold one. A public key travels as a C2SP
//! signed-note verifier key: `<name>+<key id, 8 hex digits>+<base64 of 0x06
//! and the key>`.

use base64::prelude::*;
use ml_dsa::{ExpandedSigningKey, MlDsa44, B32};
use ml_dsa::Signer as _;
use signed_note::{KeyName, NoteError, SignatureType};
use tlog_checkpoint::CheckpointSigner;
pub use tlog_cosignature::{SubtreeV1CheckpointSigner as Signer, SubtreeV1NoteVerifier as Verifier};

/// A signing key with its verifier key as text.
pub struct Key {
    pub signer: Signer,
    pub verifier_key: String,
    /// The same key, for what is not a state of a log.
    plain: Box<ExpandedSigningKey<MlDsa44>>,
}

impl Key {
    /// A gate's signature on a line it stamped ([`crate::stamp`]).
    #[must_use]
    pub fn stamp(&self, line: &crate::line::Line) -> Vec<u8> {
        self.plain.sign(&crate::stamp::message(line)).encode().to_vec()
    }

    /// A gate's signature on what it answers when asked for lines
    /// ([`crate::find`]).
    #[must_use]
    pub fn found(&self, answer: &str) -> Vec<u8> {
        self.plain.sign(&crate::find::message(answer)).encode().to_vec()
    }
}

/// A key from its name and 32-byte seed. For the log's own key the name is
/// the log's origin.
///
/// # Errors
///
/// If the name is not one a signed note allows.
pub fn key(name: &str, seed: &[u8; 32]) -> Result<Key, NoteError> {
    let sk = ExpandedSigningKey::<MlDsa44>::from_seed(&B32::from(*seed));
    let mut typed = vec![SignatureType::MlDsa44 as u8];
    typed.extend_from_slice(sk.verifying_key().encode().as_slice());
    let signer = Signer::new(KeyName::new(name.to_owned())?, sk);
    let verifier_key = format!("{name}+{:08x}+{}", signer.key_id(), BASE64_STANDARD.encode(typed));
    Ok(Key { signer, verifier_key, plain: Box::new(ExpandedSigningKey::<MlDsa44>::from_seed(&B32::from(*seed))) })
}

/// A verifier from a verifier key as text.
///
/// # Errors
///
/// If the text is not an ML-DSA-44 verifier key whose id matches.
pub fn verifier(vkey: &str) -> Result<Verifier, NoteError> {
    Verifier::new_from_encoded_key(vkey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use signed_note::NoteVerifier;

    #[test]
    fn a_verifier_key_reads_back_as_the_same_key() {
        let k = key("record.example/log", &[5; 32]).unwrap();
        let v = verifier(&k.verifier_key).unwrap();
        assert_eq!(v.key_id(), k.signer.key_id());
        assert_eq!(v.name().as_str(), "record.example/log");
        assert!(verifier(&k.verifier_key.replace("record.example", "other.example")).is_err());
    }
}
