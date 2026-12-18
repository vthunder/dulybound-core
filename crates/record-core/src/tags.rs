//! What a deal's key makes of the log.
//!
//! A deal's key is 32 random bytes held by its parties, the services it
//! names, and the store. Every line of the deal carries a tag and a hash made
//! with it, so the public log shows nothing of the deal, and whoever holds
//! the key can find every line of the deal and know none is missing: the
//! lines of a deal are tagged 0, 1, 2, ... with no gaps.
//!
//! All three are HMAC-SHA-256 under the deal's key, each with its own label.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

pub type DealKey = [u8; 32];
/// A deal's id: the SHA-256 of its proposal.
pub type DealId = [u8; 32];

fn mac(key: &DealKey, label: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    m.update(label);
    m.update(&[0]);
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// The tag of the deal's `n`th entry (from 0).
#[must_use]
pub fn entry_tag(key: &DealKey, deal: &DealId, n: u64) -> [u8; 32] {
    mac(key, b"dulybound-record/v1/entry", &[deal, &n.to_be_bytes()])
}

/// The tag of the deal's `n`th stamped dispute (from 0).
#[must_use]
pub fn stamp_tag(key: &DealKey, deal: &DealId, n: u64) -> [u8; 32] {
    mac(key, b"dulybound-record/v1/stamp", &[deal, &n.to_be_bytes()])
}

/// What a line holds of a signed entry: its hash under the deal's key.
#[must_use]
pub fn commitment(key: &DealKey, signed_entry: &[u8]) -> [u8; 32] {
    mac(key, b"dulybound-record/v1/commit", &[signed_entry])
}

/// What a stamped line holds of the dispute it keeps a place for: the hash,
/// under the deal's key, of the dispute entry's bytes. The entry, not its
/// signed form: the dispute may be signed again when it is handed in.
#[must_use]
pub fn stamp_commitment(key: &DealKey, entry: &[u8]) -> [u8; 32] {
    mac(key, b"dulybound-record/v1/stamp-commit", &[entry])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_differ_by_key_deal_number_and_purpose() {
        let (k, d) = ([1u8; 32], [2u8; 32]);
        let t = entry_tag(&k, &d, 0);
        assert_ne!(t, entry_tag(&k, &d, 1));
        assert_ne!(t, entry_tag(&[3; 32], &d, 0));
        assert_ne!(t, entry_tag(&k, &[4; 32], 0));
        assert_ne!(t, stamp_tag(&k, &d, 0));
        assert_ne!(t, commitment(&k, &[d.as_slice(), &0u64.to_be_bytes()].concat()));
        assert_eq!(t, entry_tag(&k, &d, 0));
    }
}
