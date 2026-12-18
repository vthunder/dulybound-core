//! A signed entry, and who signed it (docs/entries.md, "An entry").
//!
//! An entry is signed as a BrowserID presentation for the record's address
//! plus one signature by the presentation's access key over the entry's
//! bytes. The presentation says who acted and for whom; the signature binds
//! that to this entry.

use anyhow::{anyhow, ensure};
use base64::prelude::*;
use browserid_core::device::AccessCert;
use browserid_core::PublicKey;
use browserid_rp::Verifier;
use record_core::deal::{canonical, Entry, Refusal};
use serde::{Deserialize, Serialize};

/// The scope a grant must carry for its holder to write entries.
pub const WRITE: &str = "record:write";
/// The scope a grant must carry for its holder to read its grantor's deals.
pub const READ: &str = "record:read";
/// What the access key signs: this, then the entry's bytes.
pub const CONTEXT: &[u8] = b"dulybound-record/v1/entry\n";

#[derive(Debug, Clone, Serialize, Deserialize)]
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
        Ok(entry)
    }

    /// The message the access key signs for `entry`.
    #[must_use]
    pub fn message(entry: &Entry) -> Vec<u8> {
        [CONTEXT, &entry.bytes()].concat()
    }
}

/// Who a presentation speaks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Who {
    /// The identity that acted.
    pub actor: String,
    /// The person it acts for (the same identity when nobody granted it).
    pub person: String,
    pub scopes: Vec<String>,
}

impl Who {
    /// A person acting for themselves, or a holder of `scope` under a grant.
    #[must_use]
    pub fn may(&self, scope: &str) -> bool {
        self.actor == self.person || self.scopes.iter().any(|s| s == scope)
    }
}

/// How presentations are checked.
pub struct Settings {
    /// The record's address: the audience every presentation must name.
    pub audience: String,
    /// Fallback issuers the record accepts.
    pub accepted_fallbacks: Vec<String>,
    /// Development only: issuers trusted by a pinned key (`domain`, key),
    /// with no revocation checks.
    pub trust_issuers: Vec<(String, String)>,
    pub dev: bool,
}

pub struct Verify {
    verifier: Verifier,
    dns: Option<browserid_dnssec::DnsFetcher>,
}

impl Verify {
    /// # Errors
    ///
    /// If the settings pin issuers outside development, or a key is malformed.
    pub fn new(s: &Settings) -> anyhow::Result<Self> {
        let mut v = Verifier::new(s.audience.clone());
        for d in &s.accepted_fallbacks {
            v = v.accept_fallback(d.clone());
        }
        let dns = if s.dev {
            v = v.without_status_checks().allow_private_status_hosts();
            for (domain, key) in &s.trust_issuers {
                v = v.trust_issuer(domain.clone(), PublicKey::parse(key).map_err(|e| anyhow!("trusted issuer {domain}: {e}"))?);
            }
            None
        } else {
            ensure!(s.trust_issuers.is_empty(), "issuers are pinned only in development (RECORD_DEV=1)");
            Some(browserid_dnssec::DnsFetcher::new().map_err(|e| anyhow!(e))?)
        };
        Ok(Self { verifier: v, dns })
    }

    /// Checks a presentation for the record's address.
    ///
    /// # Errors
    ///
    /// With the reason, if it does not check.
    pub async fn presentation(&self, presentation: &str) -> Result<Who, String> {
        let id = match &self.dns {
            Some(dns) => self.verifier.verify_dnssec(presentation, dns).await,
            None => self.verifier.verify(presentation),
        }
        .map_err(|e| e.to_string())?;
        Ok(Who { actor: id.grantee, person: id.email, scopes: id.scopes })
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
        let who = self.presentation(&signed.presentation).await.map_err(|e| no("bad_presentation", e))?;
        if who.actor != entry.by {
            return Err(no("wrong_signer", format!("the entry is by {}, the presentation is {}'s", entry.by, who.actor)));
        }
        if !who.may(WRITE) {
            return Err(no("no_scope", format!("the grant does not carry {WRITE}")));
        }
        // The presentation checked, so its first object is a good access cert.
        let cert = AccessCert::parse(signed.presentation.split('~').next().unwrap_or_default()).map_err(|e| no("bad_presentation", e.to_string()))?;
        let signature = BASE64_URL_SAFE_NO_PAD.decode(&signed.signature).map_err(|_| no("bad_signature", "signature is not base64url".into()))?;
        cert.claims().access_key.verify(&Signed::message(&entry), &signature).map_err(|_| no("bad_signature", "the signature is not the access key's over this entry".into()))?;
        Ok((entry, who))
    }
}
