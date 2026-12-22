//! Presentations checked as they arrive: every signature, for this service's
//! address, now, and that nothing in them is revoked. For a service that is
//! handed presentations (the record, the relay).

use anyhow::{anyhow, ensure};
use browserid_core::device::AccessCert;
use browserid_core::PublicKey;
use browserid_rp::{Verifier, KEEP_ISSUERS_MAX};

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

pub struct Verify {
    verifier: Verifier,
    dns: Option<browserid_dnssec::DnsFetcher>,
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
        let dns = if s.dev {
            v = v.without_status_checks().allow_private_status_hosts();
            for (domain, key) in &s.trust_issuers {
                v = v.trust_issuer(domain.clone(), PublicKey::parse(key).map_err(|e| anyhow!("trusted issuer {domain}: {e}"))?);
            }
            None
        } else {
            ensure!(s.trust_issuers.is_empty(), "issuers are pinned only in development");
            Some(browserid_dnssec::DnsFetcher::new().map_err(|e| anyhow!(e))?)
        };
        Ok(Self { verifier: v, dns })
    }

    /// Checks a presentation.
    ///
    /// # Errors
    ///
    /// With the reason, if it does not check.
    pub async fn presentation(&self, presentation: &str) -> Result<Signer, String> {
        let id = match &self.dns {
            Some(dns) => self.verifier.verify_dnssec(presentation, dns).await,
            None => self.verifier.verify(presentation),
        }
        .map_err(|e| e.to_string())?;
        // The presentation checked, so its first object is a good access cert.
        let cert = AccessCert::parse(presentation.split('~').next().unwrap_or_default()).map_err(|e| e.to_string())?;
        Ok(Signer { actor: id.grantee, person: id.email, scopes: id.scopes, access_key: cert.claims().access_key.clone() })
    }
}
