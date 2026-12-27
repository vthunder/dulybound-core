//! The record over HTTP, for a service: sign entries, write them, read deals
//! and check them against the log (docs/entries.md, "Reading and writing").
//!
//! The caller brings its BrowserID presentation for the record's address
//! and, to write, the access key's seed that made it (browserid-agent's
//! `assertion_with_access_seed`).

use base64::prelude::*;
use browserid_core::KeyPair;
use dulybound_identity::{Issuers, Signer};
use record_core::deal::{deal_digest, deal_id, Deal, Entry, Kind, Status};
use record_core::full::Full;
use record_core::signed::Signed;
use record_core::public::{line_hash, Item, Public};
use record_core::tags::{commitment, entry_tag};
use record_core::{line, Receipt, Trust};
use serde::Deserialize;
use serde_json::Value;

#[derive(Clone, Debug, thiserror::Error)]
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

/// A gate's word that it took a line at its time, checked.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
pub struct Stamp {
    pub time_ms: u64,
    /// The line, base64, and the gate's signature on it: what proves the
    /// stamp should the line never reach the log.
    pub line: String,
    #[serde(default)]
    pub signature: String,
}

/// Has the gate at `url` stamp a line for a dispute the record will not take.
/// `presentation` is for the record's address and `access_seed` the seed that
/// made it: who is signed in has a share of stamps that strangers cannot use.
///
/// # Errors
///
/// [`Error::Refused`] when there were too many stamps, [`Error::Unreachable`]
/// if there is no answer, [`Error::Unchecked`] if the gate did not stamp what
/// it was asked to.
pub async fn stamp(http: &reqwest::Client, url: &str, trust: &Trust, presentation: &str, access_seed: &[u8; 32], tag: &[u8; 32], hash: &[u8; 32]) -> Result<Stamp> {
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let down = |e: reqwest::Error| Error::Unreachable(format!("the gate: {e}"));
    let key = KeyPair::from_seed(access_seed).map_err(|e| Error::Unchecked(format!("the access key: {e}")))?;
    let ask = serde_json::json!({ "tag": hex(tag), "hash": hex(hash), "presentation": presentation, "signature": BASE64_URL_SAFE_NO_PAD.encode(key.sign(&record_core::stamp::ask(tag, hash))) });
    let res = http.post(format!("{}/v1/stamp", url.trim_end_matches('/'))).timeout(std::time::Duration::from_secs(20)).json(&ask).send().await.map_err(down)?;
    let status = res.status();
    let answer: Value = res.json().await.map_err(down)?;
    if status.is_client_error() {
        let says = |k: &str| answer[k].as_str().unwrap_or_default().to_owned();
        return Err(Error::Refused { rule: says("error"), detail: says("detail") });
    }
    if !status.is_success() {
        return Err(Error::Unreachable(format!("the gate: {status} {answer}")));
    }
    let stamp: Stamp = serde_json::from_value(answer).map_err(|e| Error::Unchecked(format!("the gate's answer: {e}")))?;
    let line = BASE64_STANDARD.decode(&stamp.line).ok().and_then(|b| line::Line::from_bytes(&b)).ok_or_else(|| Error::Unchecked("the gate sent no line".into()))?;
    if line != (line::Line { kind: line::Kind::Stamped, time_ms: stamp.time_ms, tag: *tag, hash: *hash }) {
        return Err(Error::Unchecked("the gate stamped another line than it was asked to".into()));
    }
    if !trust.stamped(&line, &BASE64_STANDARD.decode(&stamp.signature).unwrap_or_default()) {
        return Err(Error::Unchecked("the gate's signature on the stamp".into()));
    }
    Ok(stamp)
}

/// Text as a note is stored: 32 random bytes, then the text. An entry holds
/// the hash of the whole, so a short note cannot be guessed from it.
#[must_use]
pub fn note(text: &str, salt: &[u8; 32]) -> Vec<u8> {
    [salt.as_slice(), text.as_bytes()].concat()
}

/// The text of a stored note.
#[must_use]
pub fn note_text(stored: &[u8]) -> Option<String> {
    String::from_utf8(stored.get(32..)?.to_vec()).ok()
}

/// Who signed an entry placed at `at_ms`, from what was signed alone.
/// `audience` is the record's address.
///
/// # Errors
///
/// [`Error::Unreachable`] if an issuer's key could not be found for now;
/// [`Error::Unchecked`] if the signatures do not check.
pub async fn signer(signed: &Signed, audience: &str, at_ms: u64, issuers: &Issuers) -> Result<Signer> {
    let bad = |why: String| Error::Unchecked(why);
    let entry = signed.entry().map_err(|r| bad(r.to_string()))?;
    let who = issuers.signer_at(&signed.presentation, audience, at_ms).await.map_err(|e| match e {
        dulybound_identity::Error::Lookup(e) => Error::Unreachable(e),
        dulybound_identity::Error::Invalid(e) => bad(e),
    })?;
    if who.actor != entry.by || !who.may("record:write") {
        return Err(bad(format!("{} did not sign an entry by {}", who.actor, entry.by)));
    }
    let signature = BASE64_URL_SAFE_NO_PAD.decode(&signed.signature).map_err(|_| bad("the signature is not base64url".into()))?;
    who.access_key.verify(&Signed::message(&entry), &signature).map_err(|_| bad("the signature is not over this entry".into()))?;
    Ok(who)
}

/// A public entry, checked, with everyone who signed in it.
#[derive(Debug, Clone)]
pub struct Witnessed {
    pub public: Public,
    /// Who signed the entry.
    pub signer: Signer,
    /// Who signed each entry it carries, in the same order.
    pub carried: Vec<Signer>,
}

/// Checks a public entry from public data alone: its receipt, the entries it
/// carries, and every signature back to its issuer.
///
/// # Errors
///
/// As [`signer`].
pub async fn witness(item: &Item, trust: &Trust, audience: &str, issuers: &Issuers) -> Result<Witnessed> {
    let public = record_core::public::check(trust, item).map_err(|e| Error::Unchecked(e.to_string()))?;
    let who = signer(&item.signed, audience, item.time_ms, issuers).await?;
    let mut carried = Vec::new();
    for signed in &public.entry.carries {
        // A carried entry was placed earlier, at a time its own line has and
        // an outsider cannot find. Its assertion says when it was signed.
        let at = dulybound_identity::made_at_ms(&signed.presentation).ok_or_else(|| Error::Unchecked("a carried entry does not say when it was signed".into()))?;
        if at > item.time_ms + 300_000 {
            return Err(Error::Unchecked("a carried entry was signed after the one that carries it".into()));
        }
        carried.push(signer(signed, audience, at, issuers).await?);
    }
    Ok(Witnessed { public, signer: who, carried })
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
    time_ms: Option<u64>,
    signed: Signed,
    #[serde(default)]
    private: Option<Value>,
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
    /// The entry's private half, if it has one.
    pub private: Option<Value>,
    pub signed: Signed,
}

impl Read {
    /// A member of the body, or of its public half.
    #[must_use]
    pub fn plain(&self, path: &str) -> Option<&Value> {
        record_core::full::plain(&self.entry, path)
    }

    /// A member of the private half.
    #[must_use]
    pub fn private(&self, path: &str) -> Option<&Value> {
        self.private.as_ref()?.pointer(path)
    }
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

fn deal_key(text: &str) -> Result<[u8; 32]> {
    BASE64_URL_SAFE_NO_PAD.decode(text).ok().and_then(|k| k.try_into().ok()).ok_or_else(|| Error::Unchecked("the deal's key is not 32 bytes".into()))
}

/// Whether `line` is the line of this entry of the deal whose key is `key`.
fn holds(line: &line::Line, key: &[u8; 32], signed: &Signed, kind: Kind) -> bool {
    match line.kind {
        line::Kind::Entry => !kind.is_public() && line.hash == commitment(key, &signed.bytes()),
        line::Kind::Public => kind.is_public() && line.hash == line_hash(signed),
        line::Kind::Stamped | line::Kind::Pause => false,
    }
}

/// A page of the public feed.
#[derive(Debug, Clone, Deserialize)]
pub struct PublicPage {
    pub entries: Vec<Item>,
    /// The cursor to read on from.
    pub next: Option<u64>,
    /// The record's time when it answered.
    pub time_ms: u64,
}

/// An entry from the feed of the caller's deals, checked.
#[derive(Debug, Clone)]
pub struct Fed {
    pub deal: String,
    pub key: [u8; 32],
    pub read: Read,
}

/// A page of the feed of the caller's deals.
#[derive(Debug, Clone)]
pub struct Page {
    pub entries: Vec<Fed>,
    /// Deals with an entry here that could not be read or does not check, and
    /// why. The cursor moves past them: ask for the whole deal later.
    pub aside: Vec<(String, Error)>,
    /// The cursor to read on from. Save it once the entries are saved.
    pub next: Option<u64>,
    /// The record's time when it answered.
    pub time_ms: u64,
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

    /// The log's pauses after place `after`, checked: each with its place.
    ///
    /// # Errors
    ///
    /// If the record does not answer, or one does not check.
    pub async fn pauses(&self, after: Option<u64>) -> Result<Vec<(u64, line::Pause)>> {
        #[derive(Deserialize)]
        struct One {
            index: u64,
            start_ms: u64,
            end_ms: u64,
            receipt: Receipt,
        }
        #[derive(Deserialize)]
        struct All {
            pauses: Vec<One>,
        }
        let mut req = self.http.get(format!("{}/v1/pauses", self.url)).timeout(std::time::Duration::from_secs(20));
        if let Some(after) = after {
            req = req.query(&[("after", after)]);
        }
        let all: All = Self::answer(req.send().await).await?;
        let mut out = Vec::with_capacity(all.pauses.len());
        for p in all.pauses {
            let said = line::Pause { start_ms: p.start_ms, end_ms: p.end_ms };
            if let Some(trust) = &self.trust {
                let checked = trust.verify(&p.receipt).map_err(|e| Error::Unchecked(format!("the pause at {}: {e}", p.index)))?;
                if checked.index != p.index || checked.line.pause() != Some(said) {
                    return Err(Error::Unchecked(format!("line {} is not the pause the record says", p.index)));
                }
            }
            out.push((p.index, said));
        }
        Ok(out)
    }

    fn auth(presentation: &str) -> String {
        format!("BrowserID {presentation}")
    }

    /// Writes a signed entry, with its private half if it has one. With a
    /// proposal, `key` is the deal's key.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] names the rule.
    pub async fn write(&self, signed: &Signed, private: Option<&Value>, key: Option<&[u8; 32]>) -> Result<Placed> {
        let mut body = serde_json::to_value(signed).expect("a signed entry is JSON");
        if let Some(private) = private {
            body["private"] = private.clone();
        }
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
        let key = deal_key(&raw.key)?;
        let mut entries = Vec::with_capacity(raw.entries.len());
        for (i, e) in raw.entries.into_iter().enumerate() {
            let n = first + i as u64;
            if e.n != n {
                return Err(bad(format!("entry {n} is missing")));
            }
            // What no countersigned state shows yet may still be anything:
            // the deal is read up to there, and goes on once it is.
            if self.trust.is_some() && e.receipt.is_none() && n > 0 {
                break;
            }
            entries.push(self.check_entry(&raw.id, &key, e)?);
        }
        Ok(View { id: raw.id, key, time_ms: raw.time_ms, deal: raw.deal, entries })
    }

    /// One entry of `deal`, against its receipt and itself.
    fn check_entry(&self, deal: &str, key: &[u8; 32], e: RawEntry) -> Result<Read> {
        let n = e.n;
        let bad = |why: String| Error::Unchecked(format!("{deal} entry {n}: {why}"));
        let digest = deal_digest(deal).ok_or_else(|| bad("not a deal's id".into()))?;
        let full = Full::open(&e.signed, e.private).map_err(|r| bad(r.to_string()))?;
        let entry = full.entry;
        let belongs = if n == 0 { deal_id(&entry.digest()) == deal } else { entry.deal.as_deref() == Some(deal) };
        if !belongs {
            return Err(bad("belongs to another deal".into()));
        }
        let mut time_ms = e.time_ms.unwrap_or(0);
        if let Some(trust) = &self.trust {
            let receipt = e.receipt.as_ref().ok_or_else(|| bad("no receipt yet".into()))?;
            let checked = trust.verify(receipt).map_err(|err| bad(err.to_string()))?;
            if checked.index != e.index || checked.line.tag != entry_tag(key, &digest, n) || !holds(&checked.line, key, &e.signed, entry.kind) {
                return Err(bad("its line in the log is for something else".into()));
            }
            time_ms = checked.line.time_ms;
        }
        Ok(Read { n, person: e.person, index: e.index, time_ms, entry, private: full.private, signed: e.signed })
    }

    /// New entries in every deal the caller may read, after the cursor
    /// `after` (from the first for `None`), in the log's order, waiting up
    /// to `wait_secs` for one. Each is checked as [`Self::deal`] checks them.
    ///
    /// # Errors
    ///
    /// If the record refuses, or what it sends does not check.
    pub async fn entries(&self, presentation: &str, after: Option<u64>, wait_secs: u64) -> Result<Page> {
        #[derive(Deserialize)]
        struct RawFed {
            deal: String,
            key: String,
            #[serde(flatten)]
            entry: RawEntry,
        }
        #[derive(Deserialize)]
        struct Named {
            deal: String,
        }
        #[derive(Deserialize)]
        struct RawPage {
            entries: Vec<Box<serde_json::value::RawValue>>,
            next: Option<u64>,
            time_ms: u64,
        }
        let mut req = self.http.get(format!("{}/v1/entries", self.url)).header("authorization", Self::auth(presentation)).query(&[("wait", wait_secs)]).timeout(std::time::Duration::from_secs(wait_secs + 30));
        if let Some(after) = after {
            req = req.query(&[("after", after)]);
        }
        let res = req.send().await;
        let raw: RawPage = match res {
            // From the text: an entry nested too deep must not hide the rest.
            Ok(r) if r.status().is_success() => {
                let text = r.text().await.map_err(|e| Error::Unreachable(e.to_string()))?;
                serde_json::from_str(&text).map_err(|e| Error::Unchecked(e.to_string()))?
            }
            other => Self::answer(other).await?,
        };
        let (mut entries, mut aside) = (Vec::with_capacity(raw.entries.len()), Vec::new());
        for e in raw.entries {
            let read = serde_json::from_str::<RawFed>(e.get()).map_err(|e| Error::Unchecked(e.to_string())).and_then(|f| {
                let key = deal_key(&f.key)?;
                Ok(Fed { read: self.check_entry(&f.deal, &key, f.entry)?, deal: f.deal, key })
            });
            match read {
                Ok(fed) => entries.push(fed),
                Err(why) => {
                    let Named { deal } = serde_json::from_str(e.get()).map_err(|e| Error::Unchecked(e.to_string()))?;
                    aside.push((deal, why));
                }
            }
        }
        Ok(Page { entries, aside, next: raw.next, time_ms: raw.time_ms })
    }

    /// Public entries after the place `after` (from the first for `None`),
    /// waiting up to `wait_secs` for one. Not checked: see [`witness`].
    ///
    /// # Errors
    ///
    /// If the record does not answer.
    pub async fn public(&self, after: Option<u64>, wait_secs: u64) -> Result<PublicPage> {
        let mut req = self.http.get(format!("{}/v1/public", self.url)).query(&[("wait", wait_secs)]).timeout(std::time::Duration::from_secs(wait_secs + 30));
        if let Some(after) = after {
            req = req.query(&[("after", after)]);
        }
        Self::answer(req.send().await).await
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
