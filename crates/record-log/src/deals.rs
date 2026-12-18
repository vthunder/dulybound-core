//! Deals over HTTP: writing entries, reading a deal, its content
//! (docs/entries.md, "Reading and writing").
//!
//! - `POST /v1/entries`: a signed entry, and with a proposal the deal's key.
//! - `GET /v1/time`: the record's clock, which every deadline is read against.
//! - `GET /v1/deals`: the caller's deals.
//! - `GET /v1/deals/{id}`: a deal's entries, receipts, key and state.
//!   `?after=<n>&wait=<secs>` waits for an entry past `n`.
//! - `PUT`, `GET`, `DELETE /v1/deals/{id}/content/{hash}`.
//!
//! Reads carry `Authorization: BrowserID <presentation>`, a presentation for
//! the record's address.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::prelude::*;
use record_core::deal::{deal_digest, deal_id, Deal, Entry, Kind, Refusal};
use record_core::tags::{commitment, entry_tag, stamp_commitment, stamp_tag};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::sequencer::{Rejected, Sequencer, Submission};
use crate::signed::{Signed, Verify, Who, READ, WRITE};
use crate::store::Store;

/// The most one piece of content may weigh.
pub const CONTENT_MAX: usize = 1024 * 1024;
/// The longest a read waits for a new entry.
const WAIT_MAX: u64 = 60;

pub struct Deals {
    sequencer: Sequencer,
    store: Mutex<Store>,
    verify: Verify,
    /// One writer at a time for each deal.
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    changed: tokio::sync::Notify,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn refusal(rule: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal { rule, detail: detail.into() }
}

/// An entry that was taken.
#[derive(Debug)]
pub struct Taken {
    pub deal: String,
    pub n: u64,
    pub index: u64,
    pub time_ms: u64,
    pub line: Vec<u8>,
    pub receipt: Option<record_core::Receipt>,
    pub state: Deal,
}

/// Who may read a deal, as it stands: its parties, the services it names,
/// and whoever has written to it or been written for.
fn members<'a>(state: &'a Deal, entry: &'a Entry, who: &'a Who) -> Vec<&'a str> {
    let t = &state.terms;
    vec![&t.proposer, &t.acceptor, &t.paymaster, &state.adjudicator, &entry.by, &who.person]
}

impl Deals {
    #[must_use]
    pub fn new(sequencer: Sequencer, store: Store, verify: Verify) -> Self {
        Self { sequencer, store: Mutex::new(store), verify, locks: Mutex::default(), changed: tokio::sync::Notify::new() }
    }

    fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().expect("the store's lock")
    }

    /// Notes in the deal's state the lines a gate stamped for it that have
    /// reached the log: places held for a dispute. Says whether any was new.
    fn holds(&self, key: &[u8; 32], digest: &[u8; 32], state: &mut Deal) -> bool {
        let mut new = false;
        loop {
            let tag = stamp_tag(key, digest, state.holds.len() as u64);
            match self.sequencer.read(|l| l.find_tag(&tag, 0)) {
                Ok(Some((_, line))) if line.kind == record_core::Kind::Stamped => {
                    state.hold(line.time_ms, line.hash);
                    new = true;
                }
                _ => return new,
            }
        }
    }

    /// Takes a signed entry into its deal, or says why not.
    ///
    /// # Errors
    ///
    /// A refusal names the rule; `unavailable` means the log or the store
    /// failed and the entry may be sent again.
    pub async fn submit(&self, signed: &Signed, key: Option<[u8; 32]>) -> Result<Taken, Refusal> {
        let down = |e: &dyn std::fmt::Display| refusal("unavailable", e.to_string());
        let (entry, who) = self.verify.signed(signed).await?;
        let bytes = signed.bytes();
        let (id, digest) = match (&entry.kind, &entry.deal) {
            (Kind::Proposal, None) => (deal_id(&entry.digest()), entry.digest()),
            (Kind::Proposal, Some(_)) => return Err(refusal("bad_entry", "a proposal has no deal member")),
            (_, Some(id)) => (id.clone(), deal_digest(id).ok_or_else(|| refusal("bad_entry", "deal is not a deal's id"))?),
            (_, None) => return Err(refusal("bad_entry", "the entry names no deal")),
        };

        let lock = self.locks.lock().expect("the locks' lock").entry(id.clone()).or_default().clone();
        let _one_writer = lock.lock().await;

        let known = self.store().deal(&id).map_err(|e| down(&e))?;
        let (key, mut state) = match (entry.kind, known, key) {
            (Kind::Proposal, None, Some(key)) => (key, None),
            (Kind::Proposal, None, None) => return Err(refusal("no_key", "a proposal comes with its deal's key")),
            (Kind::Proposal, Some(_), _) => return Err(refusal("wrong_state", "the deal already has its proposal")),
            (_, Some((key, Some(state))), _) => (key, Some(state)),
            (_, _, _) => return Err(refusal("no_deal", "there is no such deal")),
        };
        if state.is_some() && self.store().holds(&id, &bytes).map_err(|e| down(&e))? {
            return Err(refusal("repeated", "the deal already holds this signed entry"));
        }
        if let Some(state) = &mut state {
            if self.holds(&key, &digest, state) {
                self.store().save_state(&id, state).map_err(|e| down(&e))?;
            }
        }
        // A dispute a stamped line holds a place for counts from the stamp.
        let held = state.as_ref().filter(|_| entry.kind == Kind::Dispute).and_then(|s| {
            let hash = stamp_commitment(&key, &entry.bytes());
            s.holds.iter().any(|h| !h.filled && h.hash == hash).then_some(hash)
        });
        let n = state.as_ref().map_or(0, |s| s.entries);

        self.store().keep(&id, n, &bytes, &who.person, state.is_none().then_some(&key)).map_err(|e| down(&e))?;
        let check = {
            let (entry, state) = (entry.clone(), state.clone());
            Box::new(move |t: u64| match (&state, held) {
                (Some(state), Some(hash)) => state.clone().fill(&entry, &hash, t).map(|_| ()),
                (Some(state), None) => state.admit(&entry, t),
                (None, _) => Deal::open(&entry, t).map(|_| ()),
            })
        };
        let submission = Submission { kind: record_core::Kind::Entry, time_ms: None, tag: entry_tag(&key, &digest, n), hash: commitment(&key, &bytes), check: Some(check) };
        let placed = match self.sequencer.submit(submission).await {
            Ok(p) => p,
            Err(rejected) => {
                if let Err(e) = self.store().forget(&id, n) {
                    tracing::error!(deal = id, n, "forgetting a refused entry: {e}");
                }
                return Err(match rejected {
                    Rejected::Refused(r) => r,
                    Rejected::Failed(e) => refusal("unavailable", e),
                });
            }
        };

        // The line has its place, at the time the check passed for.
        let time_ms = placed.line.time_ms;
        let state = match (state, held) {
            (Some(mut s), Some(hash)) => s.fill(&entry, &hash, time_ms).map(|_| s),
            (Some(mut s), None) => s.apply(&entry, time_ms).map(|()| s),
            (None, _) => Deal::open(&entry, time_ms),
        }
        .map_err(|e| refusal("unavailable", format!("a placed entry no longer fits: {e}")))?;
        self.store().placed(&id, n, placed.index, time_ms, &state, &members(&state, &entry, &who)).map_err(|e| down(&e))?;
        self.changed.notify_waiters();
        Ok(Taken { deal: id, n, index: placed.index, time_ms, line: placed.line.to_bytes().to_vec(), receipt: placed.receipt, state })
    }

    /// At start-up: entries handed to the log before a stop. One whose line
    /// is in the log is taken into its deal; the others are forgotten.
    ///
    /// # Errors
    ///
    /// If the store or the log cannot be read or written.
    pub fn repair(&self) -> anyhow::Result<()> {
        let pending = self.store().pending()?;
        for p in pending {
            let found = (|| {
                let signed: Signed = serde_json::from_slice(&p.signed).ok()?;
                let entry = signed.entry().ok()?;
                let tag = entry_tag(&p.key, &deal_digest(&p.deal)?, p.n);
                let (index, line) = self.sequencer.read(|l| l.find_tag(&tag, 0)).ok()??;
                Some((entry, index, line))
            })();
            let Some((entry, index, line)) = found else {
                tracing::warn!(deal = p.deal, n = p.n, "an entry never reached the log; forgotten");
                self.store().forget(&p.deal, p.n)?;
                continue;
            };
            let state = match self.store().deal(&p.deal)? {
                Some((_, Some(mut s))) => s.apply(&entry, line.time_ms).map(|()| s),
                _ => Deal::open(&entry, line.time_ms),
            }
            .map_err(|e| anyhow::anyhow!("deal {} entry {}: in the log, but does not fit: {e}", p.deal, p.n))?;
            let who = Who { actor: entry.by.clone(), person: p.person.clone(), scopes: Vec::new() };
            self.store().placed(&p.deal, p.n, index, line.time_ms, &state, &members(&state, &entry, &who))?;
            tracing::info!(deal = p.deal, n = p.n, index, "an entry placed before a stop is now in its deal");
        }
        Ok(())
    }

    /// The caller, from `Authorization: BrowserID <presentation>`.
    async fn caller(&self, headers: &HeaderMap, scope: &str) -> Result<Who, Response> {
        let Some(presentation) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("BrowserID ")) else {
            return Err(refuse(StatusCode::UNAUTHORIZED, "unauthorized", "send Authorization: BrowserID <presentation>"));
        };
        let who = self.verify.presentation(presentation.trim()).await.map_err(|e| refuse(StatusCode::UNAUTHORIZED, "bad_presentation", e))?;
        if !who.may(scope) && !who.may(WRITE) {
            return Err(refuse(StatusCode::FORBIDDEN, "no_scope", format!("the grant does not carry {scope}")));
        }
        Ok(who)
    }

    /// The caller, if they may read `deal`. A deal the caller may not read
    /// looks the same as one that does not exist.
    async fn reader(&self, headers: &HeaderMap, deal: &str) -> Result<Who, Response> {
        let who = self.caller(headers, READ).await?;
        match self.store().is_member(deal, &[&who.actor, &who.person]) {
            Ok(true) => Ok(who),
            Ok(false) => Err(refuse(StatusCode::NOT_FOUND, "no_deal", "there is no such deal")),
            Err(e) => Err(refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string())),
        }
    }

    fn view(&self, id: &str, after: Option<u64>) -> Result<Option<Value>, rusqlite::Error> {
        let Some((key, Some(mut state))) = self.store().deal(id)? else { return Ok(None) };
        if deal_digest(id).is_some_and(|digest| self.holds(&key, &digest, &mut state)) {
            self.store().save_state(id, &state)?;
        }
        let entries: Vec<Value> = self
            .store()
            .entries(id, after)?
            .into_iter()
            .map(|e| {
                let receipt = e.index.and_then(|i| self.sequencer.read(|l| l.receipt(i)).ok());
                json!({ "n": e.n, "index": e.index, "time_ms": e.time_ms, "person": e.person, "signed": serde_json::from_slice::<Value>(&e.signed).unwrap_or(Value::Null), "receipt": receipt })
            })
            .collect();
        let now = now_ms();
        Ok(Some(json!({ "id": id, "key": BASE64_URL_SAFE_NO_PAD.encode(key), "time_ms": now, "status": state.status(now), "deal": state, "entries": entries })))
    }
}

fn refuse(status: StatusCode, error: &str, detail: impl Into<String>) -> Response {
    (status, Json(json!({ "error": error, "detail": detail.into() }))).into_response()
}

fn refused(r: &Refusal) -> Response {
    let status = match r.rule {
        "bad_entry" | "bad_proposal" | "bad_schedule" | "bad_contribution" | "no_key" => StatusCode::BAD_REQUEST,
        "bad_presentation" | "bad_signature" | "wrong_signer" => StatusCode::UNAUTHORIZED,
        "no_scope" => StatusCode::FORBIDDEN,
        "no_deal" => StatusCode::NOT_FOUND,
        "unavailable" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::CONFLICT,
    };
    refuse(status, r.rule, r.detail.clone())
}

pub fn router(deals: Arc<Deals>) -> Router {
    Router::new()
        .route("/v1/time", get(|| async { Json(json!({ "time_ms": now_ms() })) }))
        .route("/v1/entries", post(write))
        .route("/v1/deals", get(list))
        .route("/v1/deals/{id}", get(read))
        .route("/v1/deals/{id}/content/{hash}", get(content).put(put_content).delete(delete_content))
        .with_state(deals)
}

#[derive(Deserialize)]
struct Write {
    #[serde(flatten)]
    signed: Signed,
    /// With a proposal: the deal's key, 32 bytes, base64url.
    key: Option<String>,
}

async fn write(State(deals): State<Arc<Deals>>, Json(b): Json<Write>) -> Response {
    let key = match b.key.as_deref().map(|k| BASE64_URL_SAFE_NO_PAD.decode(k).ok().and_then(|k| <[u8; 32]>::try_from(k).ok())) {
        Some(None) => return refuse(StatusCode::BAD_REQUEST, "bad_request", "key is 32 bytes, base64url"),
        Some(k) => k,
        None => None,
    };
    match deals.submit(&b.signed, key).await {
        Ok(t) => {
            let status = t.state.status(now_ms());
            Json(json!({ "deal": t.deal, "n": t.n, "index": t.index, "time_ms": t.time_ms, "line": BASE64_STANDARD.encode(&t.line), "receipt": t.receipt, "status": status })).into_response()
        }
        Err(r) => refused(&r),
    }
}

async fn list(State(deals): State<Arc<Deals>>, headers: HeaderMap) -> Response {
    let who = match deals.caller(&headers, READ).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    let now = now_ms();
    match deals.store().deals_of(&[&who.actor, &who.person], 200) {
        Ok(found) => Json(json!({ "deals": found.iter().map(|l| json!({ "id": l.deal, "status": l.state.status(now), "entries": l.state.entries, "updated_ms": l.updated_ms, "terms": l.state.terms })).collect::<Vec<_>>() })).into_response(),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

#[derive(Deserialize)]
struct ReadQuery {
    after: Option<u64>,
    wait: Option<u64>,
}

async fn read(State(deals): State<Arc<Deals>>, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<ReadQuery>) -> Response {
    if let Err(r) = deals.reader(&headers, &id).await {
        return r;
    }
    let until = tokio::time::Instant::now() + Duration::from_secs(q.wait.unwrap_or(0).min(WAIT_MAX));
    loop {
        let changed = deals.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let view = match deals.view(&id, q.after) {
            Ok(Some(v)) => v,
            Ok(None) => return refuse(StatusCode::NOT_FOUND, "no_deal", "there is no such deal"),
            Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
        };
        let fresh = view["entries"].as_array().is_some_and(|e| !e.is_empty());
        if fresh || q.after.is_none() || tokio::time::timeout_at(until, changed).await.is_err() {
            return Json(view).into_response();
        }
    }
}

fn content_hash(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

async fn put_content(State(deals): State<Arc<Deals>>, headers: HeaderMap, Path((id, hash)): Path<(String, String)>, body: Bytes) -> Response {
    let who = match deals.reader(&headers, &id).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if !who.may(WRITE) {
        return refuse(StatusCode::FORBIDDEN, "no_scope", format!("the grant does not carry {WRITE}"));
    }
    if body.len() > CONTENT_MAX {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "too_large", format!("content is at most {CONTENT_MAX} bytes"));
    }
    if content_hash(&body) != hash {
        return refuse(StatusCode::BAD_REQUEST, "wrong_hash", "the content does not have that hash");
    }
    match deals.store().put_content(&id, &hash, &body, &who.actor) {
        Ok(()) => Json(json!({ "hash": hash, "bytes": body.len() })).into_response(),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

async fn content(State(deals): State<Arc<Deals>>, headers: HeaderMap, Path((id, hash)): Path<(String, String)>) -> Response {
    if let Err(r) = deals.reader(&headers, &id).await {
        return r;
    }
    match deals.store().content(&id, &hash) {
        Ok(Some(bytes)) => ([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response(),
        Ok(None) => refuse(StatusCode::NOT_FOUND, "no_content", "the store does not hold that content"),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

/// Content can be removed by whoever put it there, or the person they act
/// for. The entry that names its hash stays.
async fn delete_content(State(deals): State<Arc<Deals>>, headers: HeaderMap, Path((id, hash)): Path<(String, String)>) -> Response {
    let who = match deals.reader(&headers, &id).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if !who.may(WRITE) {
        return refuse(StatusCode::FORBIDDEN, "no_scope", format!("the grant does not carry {WRITE}"));
    }
    match deals.store().delete_content(&id, &hash, &[&who.actor, &who.person]) {
        Ok(true) => Json(json!({ "deleted": hash })).into_response(),
        Ok(false) => refuse(StatusCode::NOT_FOUND, "no_content", "the store holds no such content of yours"),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}
