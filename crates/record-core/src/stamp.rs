//! Stamps (docs/design.md, "A refused dispute"): what is signed to ask a gate
//! for one, and the gate's signature on the line it made. Each has a label of
//! its own, so neither passes for a signature on anything else: a signed
//! state begins with `subtree/v1`, an entry with `dulybound-record/v1/entry`.

use base64::prelude::*;
use ml_dsa::{MlDsa44, Signature, Verifier, VerifyingKey};

use crate::line::{Kind, Line};

/// What the asker's access key signs: this, then the tag and the hash.
pub const ASK: &[u8] = b"dulybound-gate/v1/ask\n";
/// What the gate's key signs: this, then the line.
pub const STAMP: &[u8] = b"dulybound-gate/v1/stamp\n";

/// The message that asks for a stamp on `tag` and `hash`.
#[must_use]
pub fn ask(tag: &[u8; 32], hash: &[u8; 32]) -> Vec<u8> {
    [ASK, tag, hash].concat()
}

/// The message a gate signs for a line it stamped.
#[must_use]
pub fn message(line: &Line) -> Vec<u8> {
    [STAMP, &line.to_bytes()].concat()
}

/// Whether `signature` is that of the gate with this verifier key on a line
/// it stamped.
#[must_use]
pub fn verify(vkey: &str, line: &Line, signature: &[u8]) -> bool {
    line.kind == Kind::Stamped && signed(vkey, &message(line), signature)
}

/// Whether `signature` is one of the key `vkey` on `message`.
pub(crate) fn signed(vkey: &str, message: &[u8], signature: &[u8]) -> bool {
    let key = || {
        let typed = BASE64_STANDARD.decode(vkey.splitn(3, '+').nth(2)?).ok()?;
        let raw = typed.strip_prefix(&[signed_note::SignatureType::MlDsa44 as u8])?;
        Some(VerifyingKey::<MlDsa44>::decode(&raw.try_into().ok()?))
    };
    let (Some(key), Ok(signature)) = (key(), Signature::<MlDsa44>::try_from(signature)) else { return false };
    key.verify(message, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::key;

    #[test]
    fn a_stamp_is_the_gates_and_for_that_line_only() {
        let gate = key("gate.test/g", &[1; 32]).unwrap();
        let line = Line { kind: Kind::Stamped, time_ms: 5, tag: [2; 32], hash: [3; 32] };
        let signature = gate.stamp(&line);
        assert!(verify(&gate.verifier_key, &line, &signature));
        assert!(!verify(&gate.verifier_key, &Line { time_ms: 6, ..line }, &signature));
        assert!(!verify(&key("gate.test/g", &[2; 32]).unwrap().verifier_key, &line, &signature));
        let entry = Line { kind: Kind::Entry, ..line };
        assert!(!verify(&gate.verifier_key, &entry, &gate.stamp(&entry)));
        assert!(!verify("no key", &line, &signature) && !verify(&gate.verifier_key, &line, &signature[1..]));
    }


    /// The JavaScript side checks the same stamp (js/test/fixtures/stamp.json).
    #[test]
    fn javascript_reads_the_same_stamp() {
        let (gate, log) = (key("gate.test/g", &[1; 32]).unwrap(), key("record.test/log", &[9; 32]).unwrap());
        let line = Line { kind: Kind::Stamped, time_ms: 1_798_000_000_123, tag: [2; 32], hash: [3; 32] };
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../js/test/fixtures/stamp.json");
        if std::env::var("RECORD_WRITE_FIXTURE").is_ok() {
            let v = serde_json::json!({ "log": log.verifier_key, "gate": gate.verifier_key, "line": BASE64_STANDARD.encode(line.to_bytes()), "signature": BASE64_STANDARD.encode(gate.stamp(&line)) });
            std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let bytes = |k: &str| BASE64_STANDARD.decode(v[k].as_str().unwrap()).unwrap();
        assert!(verify(v["gate"].as_str().unwrap(), &Line::from_bytes(&bytes("line")).unwrap(), &bytes("signature")));
    }
}
