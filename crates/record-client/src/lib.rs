//! The record over HTTP, for a service: sign entries, write them, read deals
//! and check them against the log (docs/entries.md, "Reading and writing").
//!
//! The caller brings its BrowserID presentation for the record's address
//! and, to write, the access key's seed that made it (browserid-agent's
//! `assertion_with_access_seed`).

use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use base64::prelude::*;
use browserid_core::KeyPair;
use dulybound_identity::{Issuers, Signer};
use record_core::deal::{deal_digest, deal_id, Deal, Entry, Kind, Status};
use record_core::find::{self, SignedAnswer};
use record_core::full::Full;
use record_core::signed::Signed;
use record_core::public::{line_hash, Item, Public};
use record_core::receipt::CLOCKS_MS;
use record_core::tags::{commitment, entry_tag, stamp_commitment, stamp_tag};
use record_core::{line, Receipt, Trust};
use serde::{Deserialize, Serialize};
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
    /// The record says it took the entry, and nothing proves it yet: that
    /// comes once the countersigners have signed. Read the deal to see.
    #[error("not proved to be in the log yet: {0}")]
    Unproved(String),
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
    let down = |e: reqwest::Error| Error::Unreachable(format!("the gate: {e}"));
    let key = KeyPair::from_seed(access_seed).map_err(|e| Error::Unchecked(format!("the access key: {e}")))?;
    let ask = serde_json::json!({ "tag": hex(tag), "hash": hex(hash), "presentation": presentation, "signature": BASE64_URL_SAFE_NO_PAD.encode(key.sign(&record_core::stamp::ask(tag, hash))) });
    let res = http.post(format!("{}/v1/stamp", url.trim_end_matches('/'))).timeout(Duration::from_secs(20)).json(&ask).send().await.map_err(down)?;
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

/// A line a gate stamped for a dispute in a deal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamped {
    /// Its place in the log; `None` if it has none yet.
    pub index: Option<u64>,
    /// When it reached the log, as the gate saw it.
    pub placed_ms: u64,
    pub time_ms: u64,
    pub hash: [u8; 32],
}

/// What a gate said about some tags.
#[derive(Debug, Clone)]
pub struct Found {
    /// The gate's time.
    pub time_ms: u64,
    /// How many pauses the log has.
    pub pauses: u64,
    /// Every line with one of the tags, with its place and when it came.
    pub lines: Vec<(Option<u64>, u64, line::Line)>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Asks the gate at `url` which lines carry these tags. It keeps a copy of
/// the log, so its answer holds against the record's.
///
/// # Errors
///
/// [`Error::Unreachable`] if there is no answer, [`Error::Unchecked`] if it
/// is not the gate's, or not to this question.
pub async fn find(http: &reqwest::Client, url: &str, trust: &Trust, tags: &[[u8; 32]]) -> Result<Found> {
    let down = |e: String| Error::Unreachable(format!("the gate: {e}"));
    let nonce: [u8; 32] = rand::random();
    let ask = serde_json::json!({ "nonce": hex(&nonce), "tags": tags.iter().map(|t| hex(t)).collect::<Vec<_>>() });
    let res = http.post(format!("{}/v1/find", url.trim_end_matches('/'))).timeout(Duration::from_secs(10)).json(&ask).send().await.map_err(|e| down(e.to_string()))?;
    if !res.status().is_success() {
        return Err(down(res.status().to_string()));
    }
    let said: SignedAnswer = res.json().await.map_err(|e| down(e.to_string()))?;
    let bad = |why: &str| Error::Unchecked(format!("the gate's answer: {why}"));
    let found = trust.found(&said, &find::asked(&nonce, tags)).ok_or_else(|| bad("not signed by the gate, or not to what was asked"))?;
    let lines = found.lines.iter().map(|l| Some((l.index, l.placed_ms, l.line().filter(|line| tags.contains(&line.tag))?))).collect::<Option<_>>().ok_or_else(|| bad("a line that was not asked for"))?;
    Ok(Found { time_ms: found.time_ms, pauses: found.pauses, lines })
}

/// The state a deal's entries leave, by the rules, with the places stamped
/// for its disputes and the log's pauses.
///
/// # Errors
///
/// Says which entry the rules do not allow.
pub fn replay(key: &[u8; 32], entries: &[Read], stamps: &[Stamped], pauses: &[line::Pause]) -> std::result::Result<Deal, String> {
    let open = |e: &Read| Full::open(&e.signed, e.private.clone()).map_err(|r| format!("entry {}: {r}", e.n));
    let first = entries.first().ok_or("the deal has no proposal")?;
    let mut deal = Deal::open(&open(first)?, first.time_ms).map_err(|r| format!("entry 0: {r}"))?;
    deal.pauses = pauses.to_vec();
    // The log judged each entry with the stamped lines before it, and by its
    // own clock of when they came, which only it knows to the second. So a
    // place counts as short as can be against what a deadline allows, and as
    // long as can be for the dispute it was held for.
    let mut coming: Vec<&Stamped> = stamps.iter().collect();
    for e in &entries[1..] {
        coming.retain(|s| {
            let there = s.index.is_some_and(|i| i < e.index);
            if there {
                deal.hold_placed(s.time_ms, s.hash, 0);
            }
            !there
        });
        let placed = if e.entry.kind == Kind::Dispute { u64::MAX } else { 0 };
        deal.holds.iter_mut().for_each(|h| h.placed_ms = placed);
        deal.take(&open(e)?, Some(&stamp_commitment(key, &e.entry.bytes())), e.time_ms).map_err(|r| format!("entry {}: {r}", e.n))?;
    }
    for s in coming {
        deal.hold_placed(s.time_ms, s.hash, s.placed_ms);
    }
    for h in &mut deal.holds {
        h.placed_ms = stamps.iter().find(|s| s.time_ms == h.time_ms && s.hash == h.hash).map_or(h.time_ms, |s| s.placed_ms);
    }
    Ok(deal)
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

/// A deal: its entries, each proved to be in the log, and the state they
/// leave by the rules. If it is `whole`, nothing here is the record's word.
#[derive(Debug, Clone)]
pub struct View {
    pub id: String,
    pub key: [u8; 32],
    /// The time when it was read: the record's, or the gate's if the record's
    /// is far from it.
    pub time_ms: u64,
    pub deal: Deal,
    pub entries: Vec<Read>,
    /// The places stamped for disputes in it.
    pub stamps: Vec<Stamped>,
    /// Whether the gate confirmed that nothing is left out. If it could not
    /// be asked, there may be more entries, or a stamped dispute: do nothing
    /// that rests on the other side's silence.
    pub whole: bool,
    /// How many more entries the record names that nothing proves yet.
    pub unproved: usize,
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

/// A deal's entries, each checked by itself: see [`Client::open`].
#[derive(Debug, Clone)]
pub struct Opened {
    pub key: [u8; 32],
    /// The record's time when it answered.
    pub time_ms: u64,
    pub entries: Vec<Read>,
    /// How many more entries the record names that nothing proves yet.
    pub unproved: usize,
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
    trust: Option<Arc<Trust>>,
    gate: Option<String>,
    /// The log's pauses, each with its place, as last read.
    pauses: Arc<RwLock<Vec<(u64, line::Pause)>>>,
}

/// How long the record has to answer, and to take or give content.
const ANSWER: Duration = Duration::from_secs(30);
const CONTENT: Duration = Duration::from_secs(120);

/// Why a deal could not be put together.
enum Not {
    /// The gate knows of more than the record shows. For a moment that is
    /// so of every new line: the gate signs before the record publishes.
    Behind(String),
    Failed(Error),
}

impl From<Error> for Not {
    fn from(e: Error) -> Self {
        Self::Failed(e)
    }
}

impl Client {
    /// `trust` names the log and the countersigners whose signatures every
    /// state must carry.
    #[must_use]
    pub fn new(url: &str, trust: Trust) -> Self {
        Self { trust: Some(Arc::new(trust)), ..Self::unchecked(url) }
    }

    /// FOR TESTS ONLY: a client that believes whatever it is told.
    #[must_use]
    pub fn unchecked(url: &str) -> Self {
        let http = reqwest::Client::builder().connect_timeout(Duration::from_secs(10)).timeout(ANSWER).build().unwrap_or_default();
        Self { url: url.trim_end_matches('/').to_owned(), http, trust: None, gate: None, pauses: Arc::default() }
    }

    /// The gate at `url` is asked whether a deal is whole.
    #[must_use]
    pub fn with_gate(mut self, url: &str) -> Self {
        self.gate = Some(url.trim_end_matches('/').to_owned());
        self
    }

    /// Asks the gate which lines carry these tags: see [`find`].
    ///
    /// # Errors
    ///
    /// As [`find`]; [`Error::Unreachable`] if there is no gate to ask.
    pub async fn find(&self, tags: &[[u8; 32]]) -> Result<Found> {
        let (Some(gate), Some(trust)) = (&self.gate, &self.trust) else { return Err(Error::Unreachable("no gate was named".into())) };
        find(&self.http, gate, trust, tags).await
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
    async fn pauses_after(&self, after: Option<u64>) -> Result<Vec<(u64, line::Pause)>> {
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
        let mut req = self.http.get(format!("{}/v1/pauses", self.url)).timeout(Duration::from_secs(20));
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

    /// The log's pauses as last read: deadlines wait for them.
    #[must_use]
    pub fn pauses(&self) -> Vec<line::Pause> {
        self.pauses.read().unwrap_or_else(PoisonError::into_inner).iter().map(|p| p.1).collect()
    }

    /// Reads and checks the pauses that are new, and gives them all.
    ///
    /// # Errors
    ///
    /// If the record does not answer, or one does not check.
    pub async fn read_pauses(&self) -> Result<Vec<line::Pause>> {
        let last = self.pauses.read().unwrap_or_else(PoisonError::into_inner).last().map(|p| p.0);
        let new = self.pauses_after(last).await?;
        {
            let mut kept = self.pauses.write().unwrap_or_else(PoisonError::into_inner);
            let last = kept.last().map(|p| p.0);
            kept.extend(new.into_iter().filter(|p| last.is_none_or(|l| p.0 > l)));
        }
        Ok(self.pauses())
    }

    fn auth(presentation: &str) -> String {
        format!("BrowserID {presentation}")
    }

    /// Writes a signed entry, with its private half if it has one. `key` is
    /// the deal's: a proposal brings it, and with it the receipt is checked
    /// to be for this entry.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] names the rule. With [`Error::Unproved`] the entry
    /// may be in the deal or not.
    pub async fn write(&self, signed: &Signed, private: Option<&Value>, key: &[u8; 32]) -> Result<Placed> {
        let entry = signed.entry().map_err(|r| Error::Unchecked(r.to_string()))?;
        let mut body = serde_json::to_value(signed).expect("a signed entry is JSON");
        if let Some(private) = private {
            body["private"] = private.clone();
        }
        if entry.kind == Kind::Proposal {
            body["key"] = Value::String(BASE64_URL_SAFE_NO_PAD.encode(key));
        }
        let mut placed: Placed = Self::answer(self.http.post(format!("{}/v1/entries", self.url)).json(&body).send().await).await?;
        let Some(trust) = &self.trust else { return Ok(placed) };
        let Some(receipt) = &placed.receipt else { return Err(Error::Unproved("the record gave no receipt for the entry".into())) };
        let checked = trust.verify(receipt).map_err(|e| Error::Unchecked(e.to_string()))?;
        let id = entry.deal.clone().unwrap_or_else(|| deal_id(&entry.digest()));
        let digest = deal_digest(&id).ok_or_else(|| Error::Unchecked("not a deal's id".into()))?;
        if placed.deal != id || checked.index != placed.index || checked.line.tag != entry_tag(key, &digest, placed.n) || !holds(&checked.line, key, signed, entry.kind) {
            return Err(Error::Unchecked("the receipt is not for the entry that was sent".into()));
        }
        placed.time_ms = checked.line.time_ms;
        Ok(placed)
    }

    /// Waits up to `wait_secs` for the deal to have an entry past number
    /// `after`, by the record's word.
    ///
    /// # Errors
    ///
    /// If the record refuses.
    pub async fn wait(&self, presentation: &str, id: &str, after: u64, wait_secs: u64) -> Result<()> {
        let req = self.http.get(format!("{}/v1/deals/{id}", self.url)).header("authorization", Self::auth(presentation)).query(&[("after", after), ("wait", wait_secs)]).timeout(Duration::from_secs(wait_secs + 15));
        Self::answer::<Value>(req.send().await).await.map(|_| ())
    }

    /// Reads a deal: checks every entry against the log, asks the gate
    /// whether there is more, and works the state out. `known` are the stamps
    /// an earlier read found, for when the gate does not answer.
    ///
    /// # Errors
    ///
    /// If the record refuses, or what it sends does not check, or is not all.
    pub async fn deal(&self, presentation: &str, id: &str, known: &[Stamped]) -> Result<View> {
        let mut wait = Duration::from_millis(250);
        loop {
            let raw: Value = Self::answer(self.http.get(format!("{}/v1/deals/{id}", self.url)).header("authorization", Self::auth(presentation)).send().await).await?;
            match self.put_together(id, &raw, known).await {
                Ok(view) => return Ok(view),
                Err(Not::Failed(e)) => return Err(e),
                Err(Not::Behind(why)) if wait > Duration::from_secs(4) => return Err(Error::Unchecked(format!("{id}: {why}"))),
                Err(Not::Behind(_)) => tokio::time::sleep(wait).await,
            }
            wait *= 2;
        }
    }

    /// Checks a deal as the record sent it, entry by entry: the deal asked
    /// for, each entry with a receipt for its own line, none missing between
    /// them, in the order of their times. It does not check that the rules
    /// allow them, or that there are no more: [`Self::deal`] does.
    ///
    /// # Errors
    ///
    /// Says what does not check.
    pub fn open(&self, id: &str, sent: &Value) -> Result<Opened> {
        let raw = RawView::deserialize(sent).map_err(|e| Error::Unchecked(e.to_string()))?;
        let bad = |why: String| Error::Unchecked(format!("{id}: {why}"));
        if raw.id != id {
            return Err(bad(format!("the record sent {} instead", raw.id)));
        }
        let key = deal_key(&raw.key)?;
        let given = raw.entries.len();
        let mut entries: Vec<Read> = Vec::with_capacity(given);
        for (n, e) in (0..).zip(raw.entries) {
            if e.n != n {
                return Err(bad(format!("entry {n} is missing")));
            }
            // What no countersigned state shows yet may still be anything:
            // the deal is read up to there, and goes on once it is.
            if self.trust.is_some() && e.receipt.is_none() && n > 0 {
                break;
            }
            let e = self.check_entry(id, &key, e)?;
            if entries.last().is_some_and(|before| before.time_ms > e.time_ms) {
                return Err(bad(format!("entry {n} is earlier than the one before it")));
            }
            entries.push(e);
        }
        Ok(Opened { key, time_ms: raw.time_ms, unproved: given - entries.len(), entries })
    }

    async fn put_together(&self, id: &str, sent: &Value, known: &[Stamped]) -> std::result::Result<View, Not> {
        let bad = |why: String| Error::Unchecked(format!("{id}: {why}"));
        let Opened { key, mut time_ms, entries, unproved } = self.open(id, sent)?;
        let digest = deal_digest(id).ok_or_else(|| bad("not a deal's id".into()))?;
        let mut pauses = self.pauses();
        let (stamps, whole) = match self.stamps(&key, &digest, entries.len() as u64).await {
            Ok((stamps, found)) => {
                if time_ms.abs_diff(found.time_ms) > CLOCKS_MS {
                    time_ms = found.time_ms;
                }
                if found.pauses != pauses.len() as u64 {
                    pauses = self.read_pauses().await?;
                    if found.pauses > pauses.len() as u64 {
                        return Err(Not::Behind("the record leaves out a pause".into()));
                    }
                }
                (stamps, true)
            }
            Err(Not::Failed(Error::Unreachable(_))) => {
                pauses = self.read_pauses().await?;
                (known.to_vec(), false)
            }
            Err(e) => return Err(e),
        };
        let deal = replay(&key, &entries, &stamps, &pauses).map_err(|why| if whole { bad(why) } else { Error::Unreachable(format!("the gate did not say what it stamped, and without that {id} does not add up: {why}")) })?;
        Ok(View { id: id.to_owned(), key, time_ms, deal, entries, stamps, whole, unproved })
    }

    /// The places stamped in a deal of `entries` entries, by the gate's word,
    /// which must know of no entry after those.
    async fn stamps(&self, key: &[u8; 32], digest: &[u8; 32], entries: u64) -> std::result::Result<(Vec<Stamped>, Found), Not> {
        // Who has a dispute stamped uses the tag after as many stamps as it
        // knows of, so there are none past the first tags without one.
        let (next, mut from, mut upto) = (entry_tag(key, digest, entries), 0, 4);
        let mut stamps: Vec<Stamped> = Vec::new();
        loop {
            let tags: Vec<[u8; 32]> = std::iter::once(next).chain((from..upto).map(|n| stamp_tag(key, digest, n))).collect();
            let found = self.find(&tags).await?;
            for (index, placed_ms, line) in &found.lines {
                match line.kind {
                    line::Kind::Stamped if line.tag != next => stamps.push(Stamped { index: *index, placed_ms: *placed_ms, time_ms: line.time_ms, hash: line.hash }),
                    line::Kind::Entry | line::Kind::Public if line.tag == next => return Err(Not::Behind(format!("the record leaves out entry {entries}"))),
                    // Anyone may have any tag stamped.
                    _ => {}
                }
            }
            if (stamps.len() as u64) < upto {
                stamps.sort_by_key(|s| (s.index.is_none(), s.index, s.time_ms));
                return Ok((stamps, found));
            }
            (from, upto) = (upto, (stamps.len() as u64 + 1).min(upto + find::TAGS as u64 - 1));
        }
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
        let mut req = self.http.get(format!("{}/v1/entries", self.url)).header("authorization", Self::auth(presentation)).query(&[("wait", wait_secs)]).timeout(Duration::from_secs(wait_secs + 30));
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
        let mut req = self.http.get(format!("{}/v1/public", self.url)).query(&[("wait", wait_secs)]).timeout(Duration::from_secs(wait_secs + 30));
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
        let _: Value = Self::answer(self.http.put(format!("{}/v1/deals/{deal}/content/{hash}", self.url)).timeout(CONTENT).header("authorization", Self::auth(presentation)).body(bytes).send().await).await?;
        Ok(hash)
    }

    /// Content by its hash, checked against it.
    ///
    /// # Errors
    ///
    /// If the record refuses or sends other content.
    pub async fn get(&self, presentation: &str, deal: &str, hash: &str) -> Result<Vec<u8>> {
        let res = self.http.get(format!("{}/v1/deals/{deal}/content/{hash}", self.url)).timeout(CONTENT).header("authorization", Self::auth(presentation)).send().await;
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
