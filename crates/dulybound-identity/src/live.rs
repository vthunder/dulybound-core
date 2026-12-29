//! Presentations checked as they arrive: every signature, for this service's
//! address, now, and that nothing in them is revoked. For a service that is
//! handed presentations (the record, the relay).

use anyhow::{anyhow, ensure};
use browserid_core::device::AccessCert;
use browserid_core::discovery::SupportDocument;
use browserid_core::PublicKey;
pub use browserid_core::StatusRef;
use browserid_rp::{Verifier, KEEP_ISSUERS_MAX};
use browserid_verifier::verify::fetch_foreign_status_list;
use browserid_verifier::{Discoverer, FallbackFetcher, FallbackResult, VerifierError};

use crate::Signer;

/// How presentations are checked.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The service's address: the audience every presentation must name.
    pub audience: String,
    /// Fallback issuers accepted.
    pub accepted_fallbacks: Vec<String>,
    /// Development only: issuers trusted by a pinned key (`domain`, key),
    /// with no revocation checks.
    pub trust_issuers: Vec<(String, String)>,
    pub dev: bool,
}

/// Why a presentation was not taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotTaken {
    /// It does not check, and never will.
    #[error("{0}")]
    False(String),
    /// An issuer or a revocation list could not be looked up: it may check
    /// in a moment.
    #[error("{0}")]
    Later(String),
}

impl NotTaken {
    /// The verifier gives its reasons as text. What is not known here counts
    /// as false: it is refused either way.
    fn from_text(e: String) -> Self {
        const LOOKUPS: [&str; 5] = ["discovery failed: ", "status unavailable (fail-closed): ", "did not resolve: ", "status issuer discovery '", "(cached failure)"];
        if LOOKUPS.iter().any(|l| e.contains(l)) { Self::Later(e) } else { Self::False(e) }
    }
}

pub struct Verify {
    verifier: Verifier,
    dns: Option<browserid_dnssec::DnsFetcher>,
    /// The first fallback accepted.
    fallback: String,
    /// Development only.
    pinned: Vec<(String, PublicKey)>,
}

/// Development only: the issuer of a revocation list, by its pinned key,
/// wherever it serves the list.
struct Pinned<'a> {
    keys: &'a [(String, PublicKey)],
    host: String,
}

impl Discoverer for Pinned<'_> {
    async fn discover(&self, domain: &str) -> Result<FallbackResult, VerifierError> {
        let key = self.keys.iter().find(|(d, _)| d == domain).ok_or_else(|| VerifierError::Discovery(format!("{domain} is not pinned")))?;
        let document = SupportDocument { issuer_keys: Some(key.1.clone().into()), ..SupportDocument::new() };
        Ok(FallbackResult { document, authoritative_domain: domain.into(), is_primary: true, serving_host: Some(self.host.clone()), expires: None })
    }
}

impl Verify {
    /// # Errors
    ///
    /// If the settings pin issuers outside development, or a key is malformed.
    pub fn new(s: &Settings) -> anyhow::Result<Self> {
        // A service is asked by the same few issuers' people all day.
        let mut v = Verifier::new(s.audience.clone()).keep_issuers(KEEP_ISSUERS_MAX);
        for d in &s.accepted_fallbacks {
            v = v.accept_fallback(d.clone());
        }
        let mut pinned = Vec::new();
        let dns = if s.dev {
            v = v.without_status_checks().allow_private_status_hosts();
            for (domain, key) in &s.trust_issuers {
                let key = PublicKey::parse(key).map_err(|e| anyhow!("trusted issuer {domain}: {e}"))?;
                pinned.push((domain.clone(), key.clone()));
                v = v.trust_issuer(domain.clone(), key);
            }
            None
        } else {
            ensure!(s.trust_issuers.is_empty(), "issuers are pinned only in development");
            Some(browserid_dnssec::DnsFetcher::new().map_err(|e| anyhow!(e))?)
        };
        Ok(Self { verifier: v, dns, fallback: s.accepted_fallbacks.first().cloned().unwrap_or_default(), pinned })
    }

    /// Checks a presentation.
    ///
    /// # Errors
    ///
    /// With the reason, if it does not check.
    pub async fn presentation(&self, presentation: &str) -> Result<Signer, NotTaken> {
        Ok(self.sign_in(presentation).await?.0)
    }

    /// Checks a presentation that opens a session, and says where it may be
    /// revoked while the session lasts: for [`Self::revoked`].
    ///
    /// # Errors
    ///
    /// With the reason, if it does not check.
    pub async fn sign_in(&self, presentation: &str) -> Result<(Signer, Vec<StatusRef>), NotTaken> {
        let id = match &self.dns {
            Some(dns) => self.verifier.verify_dnssec(presentation, dns).await,
            None => self.verifier.verify(presentation),
        }
        .map_err(|e| NotTaken::from_text(e.to_string()))?;
        // The presentation checked, so its first object is a good access cert.
        let cert = AccessCert::parse(presentation.split('~').next().unwrap_or_default()).map_err(|e| NotTaken::False(e.to_string()))?;
        Ok((Signer { actor: id.grantee, person: id.email, scopes: id.scopes, access_key: cert.claims().access_key.clone() }, id.status_refs))
    }

    /// Whether each of these is revoked now, by a list read now; `None` where
    /// the list cannot be read. (In development, where nothing else checks
    /// lists either, that counts as not revoked.)
    pub async fn revoked(&self, refs: &[StatusRef]) -> Vec<Option<bool>> {
        let lists = std::sync::RwLock::default();
        let mut out = Vec::new();
        for r in refs {
            let list = match &self.dns {
                Some(dns) => fetch_foreign_status_list(&r.uri, &FallbackFetcher::with_dns_fetcher(dns.clone(), self.fallback.clone()), &lists, false).await,
                None => {
                    let host = r.uri.split('/').nth(2).unwrap_or_default().to_owned();
                    fetch_foreign_status_list(&r.uri, &Pinned { keys: &self.pinned, host }, &lists, true).await
                }
            };
            out.push(list.map(|l| l.is_revoked(r.idx)).ok().or(self.dns.is_none().then_some(false)));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_could_not_be_looked_up_is_told_from_what_is_false() {
        for later in [
            "assertion rejected: discovery failed: Discovery failed for a.test: no answer",
            "assertion rejected: manager: discovery failed: x",
            "assertion rejected: fallback discovery failed: x",
            "assertion rejected: access cert status unavailable (fail-closed): fetch https://a.test/s: timed out",
            "assertion rejected: registration: the registry at https://a.test/s did not resolve: x",
        ] {
            assert!(matches!(NotTaken::from_text(later.into()), NotTaken::Later(_)), "{later}");
        }
        for no in ["assertion rejected: access cert revoked", "assertion rejected: issuer 'a.test' is not an accepted fallback", "assertion rejected: Invalid signature", "assertion rejected: issuer has no key"] {
            assert!(matches!(NotTaken::from_text(no.into()), NotTaken::False(_)), "{no}");
        }
    }
}
