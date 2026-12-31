//! Who signed something, checked after the fact.
//!
//! A service that is handed a presentation checks it at once, with its
//! revocation status. A reader of a public entry or of a relayed message
//! comes later: it has the presentation, and the moment it was accepted (the
//! entry's line, the message's time). [`Issuers::signer_at`] checks every
//! signature in it as of that moment.
//!
//! Two things it cannot see. Revocation: it asks no status list, since what
//! counts is the status then, which the record checked. And an issuer's key
//! as it was then: it finds the key the issuer has now, so once an issuer
//! has changed keys, what it signed before no longer checks (the record's
//! evidence lines are meant for that).

pub mod live;

use std::collections::HashMap;
use std::sync::Arc;

use browserid_core::chain::ChainPresentation;
use browserid_core::device::ScopeEntry;
use browserid_core::{identity::email_domain, IssuerKeys, PublicKey};
use browserid_verifier::{parse_presentation, resolve_conformant_key, FallbackFetcher};

/// Who a presentation spoke for.
#[derive(Debug, Clone)]
pub struct Signer {
    /// The identity that acted.
    pub actor: String,
    /// The person it acts for (the same identity when nobody granted it).
    pub person: String,
    /// All that the grant allows, a person's own to themself too.
    pub scopes: Vec<String>,
    /// The key that signs what the presentation came with.
    pub access_key: PublicKey,
}

impl Signer {
    /// Whether the grant carries `scope`. Nobody may more than their grant
    /// says, whoever gave it.
    #[must_use]
    pub fn may(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// The scopes a presentation acts under, by name: of the last grant in it.
///
/// # Errors
///
/// If one carries a limit (`cap` and the like). Those are for whoever is
/// shown the grant to enforce, and nothing here does: the name alone would
/// say more than was granted.
pub(crate) fn scopes(p: &ChainPresentation) -> Result<Vec<String>, String> {
    let granted = p.links.last().map_or(&p.warrant.claims().scopes, |l| &l.record.claims().scopes);
    let plain = |s: &ScopeEntry| match s {
        ScopeEntry::Bare(_) => true,
        // Asked of its JSON, so that a limit added later counts too.
        ScopeEntry::Parameterized(p) => serde_json::to_value(p).is_ok_and(|v| v.as_object().is_some_and(|o| o.len() == 1)),
    };
    if let Some(s) = granted.iter().find(|s| !plain(s)) {
        return Err(format!("the grant limits {}, and such limits are not known here", s.scope()));
    }
    Ok(granted.iter().map(|s| s.scope().to_owned()).collect())
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// The issuer's key could not be found just now. Worth trying again.
    #[error("looking up an issuer: {0}")]
    Lookup(String),
    #[error("{0}")]
    Invalid(String),
}

#[derive(Clone)]
enum Source {
    Pinned(HashMap<String, PublicKey>),
    Dns { fetcher: Arc<FallbackFetcher>, accepted: Vec<String> },
}

/// Where issuers' keys come from.
#[derive(Clone)]
pub struct Issuers {
    source: Source,
    /// Keys already found, by identity domain and issuer.
    found: Arc<tokio::sync::Mutex<HashMap<(String, String), (std::time::Instant, IssuerKeys)>>>,
    /// Lookups that failed a moment ago, and why: an issuer that does not
    /// answer costs its time once, not for everything it signed.
    failed: Arc<tokio::sync::Mutex<HashMap<(String, String), (std::time::Instant, String)>>>,
}

/// How long a key that was looked up is used without asking again.
const KEEP: std::time::Duration = std::time::Duration::from_secs(600);
/// How long a lookup that failed is not tried again.
const FAILED_FOR: std::time::Duration = std::time::Duration::from_secs(10);
/// How long one lookup may take.
const LOOKUP: std::time::Duration = std::time::Duration::from_secs(5);
/// A key kept at least this long is looked up again before something signed
/// with another is refused.
const LOOK_AGAIN_AFTER: std::time::Duration = std::time::Duration::from_secs(30);
/// How many issuers are remembered.
const MOST: usize = 10_000;

impl Issuers {
    /// Issuers by pinned keys, each believed for any identity: for tests.
    #[must_use]
    pub fn pinned(keys: impl IntoIterator<Item = (String, PublicKey)>) -> Self {
        Self { source: Source::Pinned(keys.into_iter().collect()), found: Arc::default(), failed: Arc::default() }
    }

    /// Issuers as BrowserID finds them: through DNSSEC, with `accepted` the
    /// fallback issuers believed for a domain that has none of its own.
    ///
    /// # Errors
    ///
    /// If there is no resolver to ask.
    pub fn dns(accepted: Vec<String>) -> Result<Self, Error> {
        let dns = browserid_dnssec::DnsFetcher::new().map_err(|e| Error::Lookup(e.to_string()))?;
        let broker = accepted.first().cloned().unwrap_or_else(|| "browserid.me".into());
        Ok(Self { source: Source::Dns { fetcher: Arc::new(FallbackFetcher::with_dns_fetcher(dns, broker)), accepted }, found: Arc::default(), failed: Arc::default() })
    }

    /// The keys of `iss`, if it may speak for identities of `domain`.
    /// Those kept for longer than `keep` are looked up again.
    async fn keys(&self, domain: &str, iss: &str, keep: std::time::Duration) -> Result<IssuerKeys, Error> {
        let (fetcher, accepted) = match &self.source {
            Source::Pinned(keys) => {
                let key = keys.get(iss).ok_or_else(|| Error::Invalid(format!("issuer {iss} is not trusted here")))?;
                return IssuerKeys::single(key.clone()).map_err(|e| Error::Invalid(e.to_string()));
            }
            Source::Dns { fetcher, accepted } => (fetcher, accepted),
        };
        let at = (domain.to_owned(), iss.to_owned());
        if let Some((when, keys)) = self.found.lock().await.get(&at) {
            if when.elapsed() < keep {
                return Ok(keys.clone());
            }
        }
        if let Some((when, why)) = self.failed.lock().await.get(&at) {
            if when.elapsed() < FAILED_FOR {
                return Err(Error::Lookup(why.clone()));
            }
        }
        let looked = match tokio::time::timeout(LOOKUP, resolve_conformant_key(fetcher.as_ref(), accepted, domain, iss)).await {
            Ok(Ok(keys)) => Ok(keys),
            Ok(Err(e)) if e.starts_with("discovery failed") || e.starts_with("fallback discovery failed") => Err(e),
            Ok(Err(e)) => return Err(Error::Invalid(e)),
            Err(_) => Err(format!("discovery failed: {iss} did not answer in time")),
        };
        match looked {
            Ok(keys) => {
                self.failed.lock().await.remove(&at);
                let mut found = self.found.lock().await;
                if found.len() >= MOST {
                    found.retain(|_, (when, _)| when.elapsed() < KEEP);
                }
                if found.len() < MOST {
                    found.insert(at, (std::time::Instant::now(), keys.clone()));
                }
                Ok(keys)
            }
            Err(why) => {
                let mut failed = self.failed.lock().await;
                failed.retain(|_, (when, _)| when.elapsed() < FAILED_FOR);
                if failed.len() < MOST {
                    failed.insert(at, (std::time::Instant::now(), why.clone()));
                }
                Err(Error::Lookup(why))
            }
        }
    }

    /// Checks `presentation`, for `audience`, as of `at_ms`.
    ///
    /// # Errors
    ///
    /// [`Error::Lookup`] if an issuer's key could not be found for now;
    /// [`Error::Invalid`] if the presentation does not check.
    pub async fn signer_at(&self, presentation: &str, audience: &str, at_ms: u64) -> Result<Signer, Error> {
        match self.signer_with(presentation, audience, at_ms, KEEP).await {
            // The issuer may have another key since it was looked up.
            Err(Error::Invalid(_)) if matches!(self.source, Source::Dns { .. }) => self.signer_with(presentation, audience, at_ms, LOOK_AGAIN_AFTER).await,
            done => done,
        }
    }

    async fn signer_with(&self, presentation: &str, audience: &str, at_ms: u64, keep: std::time::Duration) -> Result<Signer, Error> {
        let bad = |e: &dyn std::fmt::Display| Error::Invalid(e.to_string());
        let p: ChainPresentation = parse_presentation(presentation).map_err(|e| bad(&e))?;
        let domain = |identity: &str| email_domain(identity).map(str::to_owned).ok_or_else(|| Error::Invalid(format!("{identity} is not an identity")));

        // Every issuer named, each for the identity it speaks for.
        let access = p.access_cert.claims();
        let warrant = p.warrant.claims();
        let mut wanted = vec![(domain(&access.identity)?, access.iss.clone()), (domain(&warrant.grantor)?, p.config_cert.claims().iss.clone())];
        let mut registries = Vec::new();
        for link in &p.links {
            wanted.push((domain(&link.record.claims().manager)?, link.config_cert.claims().iss.clone()));
            registries.push(link.registration.claims().iss.clone());
        }
        let mut issuers: HashMap<String, IssuerKeys> = HashMap::new();
        for (domain, iss) in wanted {
            let keys = self.keys(&domain, &iss, keep).await?;
            issuers.insert(iss, keys);
        }
        for host in registries {
            if !issuers.contains_key(&host) {
                let keys = self.keys(&host, &host, keep).await?;
                issuers.insert(host, keys);
            }
        }
        let find = |iss: &str| issuers.get(iss).cloned().ok_or_else(|| browserid_core::Error::DiscoveryFailed { domain: iss.to_owned(), reason: "not looked up".into() });
        let chain = p.verify_at(audience, i64::try_from(at_ms / 1000).unwrap_or(i64::MAX), find, |host, _| find(host)).map_err(|e| bad(&e))?;
        Ok(Signer { actor: chain.actor().to_owned(), person: chain.owner().to_owned(), scopes: scopes(&p).map_err(Error::Invalid)?, access_key: p.access_cert.claims().access_key.clone() })
    }
}

/// What identifies a presentation's assertion, however the rest of it is put
/// together: the hash of the access key and of what that key signed. (An
/// assertion alone does not say whose it is: everyone's, made in one second
/// for one address, read the same.) Whoever publishes or passes on a
/// presentation must stop taking it as proof of who is asking, and this is
/// what to remember it by.
#[must_use]
pub fn mark(presentation: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut parts = presentation.split('~');
    let (cert, assertion) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    // One whose certificate does not parse is refused everywhere; its text
    // stands in for the key.
    let key = browserid_core::device::AccessCert::parse(cert).map_or_else(|_| cert.to_owned(), |c| c.claims().access_key.to_typed());
    let signed = assertion.rsplit_once('.').map_or(assertion, |(signed, _)| signed);
    Sha256::digest([key.as_bytes(), b"\n", signed.as_bytes()].concat()).into()
}

/// The claims of a signed token, unchecked.
fn claims(token: &str) -> Option<serde_json::Value> {
    use base64::prelude::*;
    serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?).ok()
}

/// Who a presentation says acts, and for which person: unchecked, for one
/// that somebody trusted has checked already.
#[must_use]
pub fn claimed(presentation: &str) -> Option<(String, String)> {
    let p: ChainPresentation = parse_presentation(presentation).ok()?;
    Some((p.access_cert.claims().identity.clone(), p.warrant.claims().grantor.clone()))
}

/// When a presentation's assertion was made, by its own word.
#[must_use]
pub fn made_at_ms(presentation: &str) -> Option<u64> {
    claims(presentation.split('~').nth(1)?)?.get("iat")?.as_u64()?.checked_mul(1000)
}

/// When a presentation's assertion ends, by its own word.
#[must_use]
pub fn ends_at_ms(presentation: &str) -> Option<u64> {
    claims(presentation.split('~').nth(1)?)?.get("exp")?.as_u64()?.checked_mul(1000)
}

/// How far from now a signature may say it was made.
pub const MADE_WITHIN_MS: u64 = 10 * 60 * 1000;

/// Whether a presentation that signs something says it was made about now.
/// A later reader checks it as of that time, so without it, or with another,
/// nobody could check it any more.
#[must_use]
pub fn made_now(presentation: &str) -> bool {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    made_at_ms(presentation).is_some_and(|at| at.abs_diff(now) <= MADE_WITHIN_MS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use browserid_core::device::{AccessCert, Holder};
    use browserid_core::{Assertion, KeyPair};

    #[test]
    fn a_mark_is_one_keys_and_stays_whatever_is_put_around_the_assertion() {
        let (issuer, ada, bob) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
        let cert = |who: &str, key: &KeyPair| AccessCert::create("idp.test", who, Holder::new("ag.k1").unwrap(), &key.public_key(), chrono::Duration::hours(1), &issuer, None).unwrap().encoded().to_owned();
        let assert = |key: &KeyPair| Assertion::create("https://x.test", chrono::Duration::minutes(5), key).unwrap().encoded().to_owned();
        // Both in one second: what they say is then the same.
        let (a, b) = loop {
            let (a, b) = (assert(&ada), assert(&bob));
            if a.rsplit_once('.').unwrap().0 == b.rsplit_once('.').unwrap().0 {
                break (a, b);
            }
        };
        let adas = format!("{}~{a}~w~c", cert("ada@x.test", &ada));
        assert_ne!(mark(&adas), mark(&format!("{}~{b}~w~c", cert("bob@x.test", &bob))));
        assert_eq!(mark(&adas), mark(&format!("{}~{a}~other~grant", cert("ada@x.test", &ada))));
        assert_eq!(ends_at_ms(&adas).unwrap() - made_at_ms(&adas).unwrap(), 5 * 60_000);
    }
}
