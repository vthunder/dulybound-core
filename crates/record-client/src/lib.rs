//! The record over HTTP, for a service: sign entries, write them, read deals
//! and check them against the log (docs/entries.md, "Reading and writing").
//!
//! The caller brings its BrowserID presentation for the record's address
//! and, to write, the access key's seed that made it (browserid-agent's
//! `assertion_with_access_seed`).

use base64::prelude::*;
use browserid_core::KeyPair;
use record_core::deal::{deal_digest, deal_id, Deal, Entry, Kind, Status};
use record_core::signed::Signed;
use record_core::tags::{commitment, entry_tag};
use record_core::{Receipt, Trust};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The record refused, under this rule.
    #[error("{rule}: {detail}")]
    Refused { rule: String, detail: String },
    #[error("no answer from the record: {0}")]
    Unreachable(String),
    /// What the record sent does not check against the log.
    #[error("the record's answer does not check: {0}")]
    Unchecked(String),
}

impl Error {
    /// The rule a refusal was made under.
    #[must_use]
    pub fn rule(&self) -> Option<&str> {
        match self {
            Self::Refused { rule, .. } => Some(rule),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Signs `entry` with the access key whose seed made `presentation`.
///
/// # Errors
///
/// If the seed is not a key.
pub fn sign(entry: &Entry, presentation: &str, access_seed: &[u8; 32]) -> Result<Signed> {
    let key = KeyPair::from_seed(access_seed).map_err(|e| Error::Unchecked(format!("the access key: {e}")))?;
    Ok(Signed { entry: BASE64_URL_SAFE_NO_PAD.encode(entry.bytes()), presentation: presentation.to_owned(), signature: BASE64_URL_SAFE_NO_PAD.encode(key.sign(&Signed::message(entry))) })
}

/// What the record answers when it takes an entry.
#[derive(Debug, Clone, Deserialize)]
pub struct Placed {
    pub deal: String,
    pub n: u64,
    pub index: u64,
    pub time_ms: u64,
    pub receipt: Option<Receipt>,
    pub status: Value,
}

#[derive(Debug, Clone, Deserialize)]
struct RawEntry {
    n: u64,
    #[serde(default)]
    person: String,
    index: u64,
    signed: Signed,
    receipt: Option<Receipt>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawView {
    id: String,
    key: String,
    time_ms: u64,
    deal: Deal,
    entries: Vec<RawEntry>,
}

/// One entry of a deal, checked.
#[derive(Debug, Clone)]
pub struct Read {
    pub n: u64,
    /// The person the writer acted for.
    pub person: String,
    pub index: u64,
    pub time_ms: u64,
    pub entry: Entry,
    pub signed: Signed,
}

/// A deal as the record has it.
#[derive(Debug, Clone)]
pub struct View {
    pub id: String,
    pub key: [u8; 32],
    /// The record's time when it answered.
    pub time_ms: u64,
    pub deal: Deal,
    pub entries: Vec<Read>,
}

impl View {
    /// Where the deal stood when the record answered.
    #[must_use]
    pub fn status(&self) -> Status {
        self.deal.status(self.time_ms)
    }

    /// The latest entry of `kind`, if any was read.
    #[must_use]
    pub fn last(&self, kind: Kind) -> Option<&Read> {
        self.entries.iter().rev().find(|e| e.entry.kind == kind)
    }
}

/// A deal in the caller's list.
#[derive(Debug, Clone, Deserialize)]
pub struct Listed {
    pub id: String,
    pub status: Value,
    pub entries: u64,
    pub updated_ms: u64,
    pub terms: Value,
}

#[derive(Clone)]
pub struct Client {
    url: String,
    http: reqwest::Client,
    trust: Option<std::sync::Arc<Trust>>,
}

impl Client {
    /// `trust` names the log and the countersigners whose signatures every
    /// state must carry. Without it nothing read is checked: for tests only.
    #[must_use]
    pub fn new(url: &str, trust: Option<Trust>) -> Self {
        Self { url: url.trim_end_matches('/').to_owned(), http: reqwest::Client::new(), trust: trust.map(std::sync::Arc::new) }
    }

    async fn answer<T: serde::de::DeserializeOwned>(res: reqwest::Result<reqwest::Response>) -> Result<T> {
        let res = res.map_err(|e| Error::Unreachable(e.to_string()))?;
        let status = res.status();
        let body: Value = res.json().await.map_err(|e| Error::Unreachable(e.to_string()))?;
        if !status.is_success() {
            let text = |k: &str| body.get(k).and_then(Value::as_str).unwrap_or_default().to_owned();
            return Err(Error::Refused { rule: if text("error").is_empty() { format!("http_{}", status.as_u16()) } else { text("error") }, detail: text("detail") });
        }
        serde_json::from_value(body).map_err(|e| Error::Unchecked(e.to_string()))
    }

    /// The record's clock, in milliseconds: what every deadline is read against.
    ///
    /// # Errors
    ///
    /// If the record does not answer.
    pub async fn now_ms(&self) -> Result<u64> {
        #[derive(Deserialize)]
        struct Time {
            time_ms: u64,
        }
        Ok(Self::answer::<Time>(self.http.get(format!("{}/v1/time", self.url)).send().await).await?.time_ms)
    }

    fn auth(presentation: &str) -> String {
        format!("BrowserID {presentation}")
    }

    /// Writes a signed entry. With a proposal, `key` is the deal's key.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] names the rule.
    pub async fn write(&self, signed: &Signed, key: Option<&[u8; 32]>) -> Result<Placed> {
        let mut body = serde_json::to_value(signed).expect("a signed entry is JSON");
        if let Some(key) = key {
            body["key"] = Value::String(BASE64_URL_SAFE_NO_PAD.encode(key));
        }
        let placed: Placed = Self::answer(self.http.post(format!("{}/v1/entries", self.url)).json(&body).send().await).await?;
        if let (Some(trust), Some(receipt)) = (&self.trust, &placed.receipt) {
            trust.verify(receipt).map_err(|e| Error::Unchecked(e.to_string()))?;
        }
        Ok(placed)
    }

    /// Reads a deal, checking every entry against the log. `after` and
    /// `wait_secs` hold the read until there is an entry past that number.
    ///
    /// # Errors
    ///
    /// If the record refuses, or what it sends does not check.
    pub async fn deal(&self, presentation: &str, id: &str, after: Option<u64>, wait_secs: u64) -> Result<View> {
        let mut req = self.http.get(format!("{}/v1/deals/{id}", self.url)).header("authorization", Self::auth(presentation));
        if let Some(after) = after {
            req = req.query(&[("after", after), ("wait", wait_secs)]).timeout(std::time::Duration::from_secs(wait_secs + 15));
        }
        let raw: RawView = Self::answer(req.send().await).await?;
        self.check(raw, after.map_or(0, |a| a + 1))
    }

    fn check(&self, raw: RawView, first: u64) -> Result<View> {
        let bad = |why: String| Error::Unchecked(why);
        let key: [u8; 32] = BASE64_URL_SAFE_NO_PAD.decode(&raw.key).ok().and_then(|k| k.try_into().ok()).ok_or_else(|| bad("the deal's key is not 32 bytes".into()))?;
        let digest = deal_digest(&raw.id).ok_or_else(|| bad("not a deal's id".into()))?;
        let mut entries = Vec::with_capacity(raw.entries.len());
        for (i, e) in raw.entries.into_iter().enumerate() {
            let n = first + i as u64;
            if e.n != n {
                return Err(bad(format!("entry {n} is missing")));
            }
            let entry = e.signed.entry().map_err(|r| bad(format!("entry {n}: {r}")))?;
            let belongs = if n == 0 { deal_id(&entry.digest()) == raw.id } else { entry.deal.as_deref() == Some(raw.id.as_str()) };
            if !belongs {
                return Err(bad(format!("entry {n} belongs to another deal")));
            }
            let mut time_ms = 0;
            if let Some(trust) = &self.trust {
                let receipt = e.receipt.as_ref().ok_or_else(|| bad(format!("entry {n} has no receipt yet")))?;
                let checked = trust.verify(receipt).map_err(|err| bad(format!("entry {n}: {err}")))?;
                if checked.index != e.index || checked.line.tag != entry_tag(&key, &digest, n) || checked.line.hash != commitment(&key, &e.signed.bytes()) {
                    return Err(bad(format!("entry {n}: its line in the log is for something else")));
                }
                time_ms = checked.line.time_ms;
            }
            entries.push(Read { n, person: e.person, index: e.index, time_ms, entry, signed: e.signed });
        }
        Ok(View { id: raw.id, key, time_ms: raw.time_ms, deal: raw.deal, entries })
    }

    /// The caller's deals, and those naming it paymaster or adjudicator.
    ///
    /// # Errors
    ///
    /// If the record refuses.
    pub async fn deals(&self, presentation: &str) -> Result<Vec<Listed>> {
        #[derive(Deserialize)]
        struct List {
            deals: Vec<Listed>,
        }
        Ok(Self::answer::<List>(self.http.get(format!("{}/v1/deals", self.url)).header("authorization", Self::auth(presentation)).send().await).await?.deals)
    }

    /// Keeps content for a deal and returns its hash, as an entry names it.
    ///
    /// # Errors
    ///
    /// If the record refuses.
    pub async fn put(&self, presentation: &str, deal: &str, bytes: Vec<u8>) -> Result<String> {
        let hash = record_core::signed::content_hash(&bytes);
        let _: Value = Self::answer(self.http.put(format!("{}/v1/deals/{deal}/content/{hash}", self.url)).header("authorization", Self::auth(presentation)).body(bytes).send().await).await?;
        Ok(hash)
    }

    /// Content by its hash, checked against it.
    ///
    /// # Errors
    ///
    /// If the record refuses or sends other content.
    pub async fn get(&self, presentation: &str, deal: &str, hash: &str) -> Result<Vec<u8>> {
        let res = self.http.get(format!("{}/v1/deals/{deal}/content/{hash}", self.url)).header("authorization", Self::auth(presentation)).send().await;
        match res {
            Ok(r) if r.status().is_success() => {
                let bytes = r.bytes().await.map_err(|e| Error::Unreachable(e.to_string()))?.to_vec();
                if record_core::signed::content_hash(&bytes) != hash {
                    return Err(Error::Unchecked("the store sent other content".into()));
                }
                Ok(bytes)
            }
            other => Self::answer(other).await,
        }
    }
}
