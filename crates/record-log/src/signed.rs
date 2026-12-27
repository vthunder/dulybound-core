//! A signed entry, and who signed it (docs/entries.md, "An entry").
//!
//! An entry is signed as a BrowserID presentation for the record's address
//! plus one signature by the presentation's access key over the entry's
//! bytes. The presentation says who acted and for whom; the signature binds
//! that to this entry.

use base64::prelude::*;
pub use dulybound_identity::live::{NotTaken, Settings};
pub use dulybound_identity::{mark, Signer as Who};
use record_core::deal::{Entry, Refusal};
pub use record_core::signed::{Signed, CONTEXT};

/// The scope a grant must carry for its holder to write entries.
pub const WRITE: &str = "record:write";
/// The scope a grant must carry for its holder to read its grantor's deals.
pub const READ: &str = "record:read";

pub struct Verify(dulybound_identity::live::Verify);

impl Verify {
    /// # Errors
    ///
    /// If the settings pin issuers outside development, or a key is malformed.
    pub fn new(s: &Settings) -> anyhow::Result<Self> {
        Ok(Self(dulybound_identity::live::Verify::new(s)?))
    }

    /// Checks a presentation for the record's address.
    ///
    /// # Errors
    ///
    /// With the reason, if it does not check.
    pub async fn presentation(&self, presentation: &str) -> Result<Who, NotTaken> {
        self.0.presentation(presentation).await
    }

    /// Checks a signed entry: the presentation, that its actor is the
    /// entry's `by` and may write, and the signature over the entry.
    ///
    /// # Errors
    ///
    /// Says which rule it breaks.
    pub async fn signed(&self, signed: &Signed) -> Result<(Entry, Who), Refusal> {
        let no = |rule: &'static str, detail: String| Refusal { rule, detail };
        let entry = signed.entry()?;
        if !dulybound_identity::made_now(&signed.presentation) {
            return Err(no("bad_presentation", "the assertion must say when it was made (iat), and that must be now".into()));
        }
        let who = self.presentation(&signed.presentation).await.map_err(|e| match e {
            NotTaken::Later(e) => no("unavailable", format!("who signed it cannot be looked up now; try again: {e}")),
            NotTaken::False(e) => no("bad_presentation", e),
        })?;
        if who.actor != entry.by {
            return Err(no("wrong_signer", format!("the entry is by {}, the presentation is {}'s", entry.by, who.actor)));
        }
        if !who.may(WRITE) {
            return Err(no("no_scope", format!("the grant does not carry {WRITE}")));
        }
        let signature = BASE64_URL_SAFE_NO_PAD.decode(&signed.signature).map_err(|_| no("bad_signature", "signature is not base64url".into()))?;
        who.access_key.verify(&Signed::message(&entry), &signature).map_err(|_| no("bad_signature", "the signature is not the access key's over this entry".into()))?;
        Ok((entry, who))
    }
}
