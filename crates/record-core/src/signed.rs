//! A signed entry (docs/entries.md, "An entry"): the entry, a BrowserID
//! presentation for the record's address, and a signature over the entry by
//! the presentation's access key.

use base64::prelude::*;
use serde::{Deserialize, Serialize};

use crate::deal::{canonical, Entry, Refusal};

/// What the access key signs: this, then the entry's bytes.
pub const CONTEXT: &[u8] = b"dulybound-record/v1/entry\n";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    /// The entry's canonical JSON, base64url.
    pub entry: String,
    pub presentation: String,
    /// By the presentation's access key over [`CONTEXT`] and the entry's
    /// bytes, base64url.
    pub signature: String,
}

impl Signed {
    /// The signed object's bytes: what a line's hash is taken over.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        canonical(&serde_json::to_value(self).expect("a signed entry is JSON")).into_bytes()
    }

    /// The entry, which must be in canonical form.
    ///
    /// # Errors
    ///
    /// If it is not an entry, or not canonical.
    pub fn entry(&self) -> Result<Entry, Refusal> {
        let bad = |detail: &str| Refusal { rule: "bad_entry", detail: detail.into() };
        let bytes = BASE64_URL_SAFE_NO_PAD.decode(&self.entry).map_err(|_| bad("entry is not base64url"))?;
        let entry: Entry = serde_json::from_slice(&bytes).map_err(|e| bad(&format!("not an entry: {e}")))?;
        if entry.bytes() != bytes {
            return Err(bad("the entry is not in canonical JSON"));
        }
        if entry.v != 1 {
            return Err(bad("v must be 1"));
        }
        Ok(entry)
    }

    /// The message the access key signs for `entry`.
    #[must_use]
    pub fn message(entry: &Entry) -> Vec<u8> {
        [CONTEXT, &entry.bytes()].concat()
    }
}


/// The hash of content as entries carry it: `sha256:` and hex.
#[must_use]
pub fn content_hash(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::from("sha256:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}
