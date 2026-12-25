//! The gate (docs/design.md, "Countersigners" and "A refused dispute").
//!
//! The gate is a countersigner that keeps its own copy of the log. It signs
//! a state of the log only when
//!
//! 1. the log signed it, and it extends the last state the gate signed;
//! 2. the gate has fetched every line up to that state and they hash to it;
//! 3. every line the gate stamped more than a minute ago is among them.
//!
//! Anyone can ask the gate to stamp a line: a tag and a hash, to which the
//! gate adds its time. The gate hands the line to the log. A log that will
//! not include it gets no more signatures from the gate, so it cannot
//! publish anything, and everyone can see that it stopped.
//!
//! To the log the gate looks like a witness: `POST /add-checkpoint`, as in
//! C2SP tlog-witness. The gate fetches lines from the log's `/v1/lines`
//! rather than being sent them (tlog-mirror's `add-entries`): what it checks
//! is the same.

use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::prelude::*;
use record_core::keys::{key, verifier, Key};
use record_core::{Hash, Kind, Line, LINE_LEN};
use record_log::log::Log;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use signed_note::VerifierList;
use tlog_checkpoint::CheckpointSigner;
use tlog_witness::{serialize_add_checkpoint_response, validate_add_checkpoint_request, validate_checkpoint_transition, verify_trusted_checkpoint_signature, CheckpointState, CheckpointTransitionError, CONTENT_TYPE_TLOG_SIZE};

/// How long the log has to include a stamped line before the gate stops
/// signing its states.
pub const GRACE: Duration = Duration::from_secs(60);

/// How many stamped lines go to the log in one request; it takes 1000.
const HAND_OVER: usize = 500;

pub struct Settings {
    /// The gate's name, URL-like.
    pub name: String,
    pub seed: [u8; 32],
    /// The log it countersigns: its origin, verifier key and address.
    pub log_origin: String,
    pub log_vkey: String,
    pub log_url: String,
    /// Lets the gate hand the log its stamped lines.
    pub log_token: String,
    pub grace: Duration,
    /// The most stamps taken in any one minute.
    pub stamps_per_minute: u32,
}

pub struct Gate {
    key: Key,
    settings: Settings,
    http: reqwest::Client,
    /// One state is considered at a time.
    turn: tokio::sync::Mutex<()>,
    /// Stamped lines are handed over by one caller at a time.
    handing: tokio::sync::Mutex<()>,
    inner: Mutex<Inner>,
}

struct Inner {
    /// The gate's copy of the log's lines: as long as the last state the gate
    /// signed, once [`Gate::catch_up`] has run.
    copy: Log,
    db: Connection,
    recent_stamps: Vec<u64>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn text(status: StatusCode, body: impl Into<String>) -> Response {
    (status, body.into()).into_response()
}

impl Gate {
    /// # Errors
    ///
    /// If the data directory or a key cannot be used.
    pub fn open(dir: &Path, settings: Settings) -> anyhow::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let key = key(&settings.name, &settings.seed).map_err(|e| anyhow::anyhow!("the gate's name: {e}"))?;
        verifier(&settings.log_vkey).map_err(|e| anyhow::anyhow!("the log's verifier key: {e}"))?;
        // The copy is kept with the log's own code; it signs nothing.
        let copy = Log::open(&dir.join("copy.sqlite"), &dir.join("copy"), record_core::keys::key(&settings.name, &settings.seed).map_err(|e| anyhow::anyhow!("{e}"))?)?;
        let db = Connection::open(dir.join("gate.sqlite"))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "FULL")?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS signed (id INTEGER PRIMARY KEY CHECK (id = 1), size INTEGER NOT NULL, hash BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS stamps (
               tag BLOB PRIMARY KEY,
               hash BLOB NOT NULL,
               time_ms INTEGER NOT NULL,
               idx INTEGER
             );",
        )?;
        let gate = Self { key, settings, http: reqwest::Client::builder().timeout(Duration::from_secs(10)).build()?, turn: tokio::sync::Mutex::new(()), handing: tokio::sync::Mutex::new(()), inner: Mutex::new(Inner { copy, db, recent_stamps: Vec::new() }) };
        // What the gate signed is what counts. A stop between taking lines and
        // signing leaves lines too many; a copy that does not hash to the
        // state signed is of no use, and is taken again from the log.
        if let Some(signed) = gate.signed()? {
            let mut inner = gate.inner();
            inner.copy.truncate(signed.size)?;
            if inner.copy.size()? == signed.size && inner.copy.root(signed.size).ok() != Some(signed.hash) {
                tracing::error!(size = signed.size, "the copy is not what this gate signed; taking it again");
                inner.copy.truncate(0)?;
            }
        } else {
            gate.inner().copy.truncate(0)?;
        }
        Ok(gate)
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        // Also after a panic: what it writes it writes in transactions.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn verifier_key(&self) -> &str {
        &self.key.verifier_key
    }

    fn signed(&self) -> anyhow::Result<Option<CheckpointState>> {
        let row: Option<(i64, Vec<u8>)> = self.inner().db.query_row("SELECT size, hash FROM signed WHERE id = 1", [], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        Ok(row.and_then(|(size, hash)| Some(CheckpointState { size: size as u64, hash: Hash(hash.try_into().ok()?) })))
    }

    /// Stamps a line: gives the tag and hash the gate's time, and keeps it
    /// until the log has included it. Asking again for a tag already stamped
    /// answers with the line as it was stamped.
    ///
    /// # Errors
    ///
    /// When too many stamps were asked for in the last minute.
    pub fn stamp(&self, tag: [u8; 32], hash: [u8; 32]) -> anyhow::Result<Option<Line>> {
        let mut inner = self.inner();
        let known: Option<(Vec<u8>, i64)> = inner.db.query_row("SELECT hash, time_ms FROM stamps WHERE tag = ?1", params![tag.as_slice()], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        if let Some((hash, time_ms)) = known {
            let hash: [u8; 32] = hash.try_into().map_err(|_| anyhow::anyhow!("a stored hash is not 32 bytes"))?;
            return Ok(Some(Line { kind: Kind::Stamped, time_ms: time_ms as u64, tag, hash }));
        }
        let now = now_ms();
        inner.recent_stamps.retain(|t| now.saturating_sub(*t) < 60_000);
        if inner.recent_stamps.len() >= self.settings.stamps_per_minute as usize {
            return Ok(None);
        }
        inner.recent_stamps.push(now);
        inner.db.execute("INSERT INTO stamps (tag, hash, time_ms) VALUES (?1, ?2, ?3)", params![tag.as_slice(), hash.as_slice(), int(now)])?;
        Ok(Some(Line { kind: Kind::Stamped, time_ms: now, tag, hash }))
    }

    /// Stamped lines the log has not been seen to include.
    fn outstanding(&self) -> anyhow::Result<Vec<Line>> {
        Ok(self.outstanding_now()?.0)
    }

    /// The same, and the time up to which these are all: nothing is stamped
    /// while they are read.
    fn outstanding_now(&self) -> anyhow::Result<(Vec<Line>, u64)> {
        let inner = self.inner();
        let now = now_ms();
        let mut st = inner.db.prepare_cached("SELECT tag, hash, time_ms FROM stamps WHERE idx IS NULL ORDER BY time_ms")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (tag, hash, time_ms) = row?;
            if let (Ok(tag), Ok(hash)) = (tag.try_into(), hash.try_into()) {
                out.push(Line { kind: Kind::Stamped, time_ms: time_ms as u64, tag, hash });
            }
        }
        // A stamp of this very millisecond may still come.
        Ok((out, now.saturating_sub(1)))
    }

    /// Hands the log every stamped line the gate has not seen in it, whatever
    /// the log answered before, and says up to when that is all: until then
    /// the log takes no deadline as passed in silence. Run this every few
    /// seconds, also with nothing to hand over.
    pub async fn hand_over(&self) {
        let _one = self.handing.lock().await;
        let (outstanding, until) = match self.outstanding_now() {
            Ok(o) => o,
            Err(e) => return tracing::error!("reading the stamped lines: {e}"),
        };
        // Many at once: the gate signs nothing while an old one is missing, so
        // after an outage of the log everyone waits for the last of them.
        let chunks: Vec<&[Line]> = if outstanding.is_empty() { vec![&[]] } else { outstanding.chunks(HAND_OVER).collect() };
        let mut all = true;
        for (i, lines) in chunks.iter().enumerate() {
            let last = i + 1 == chunks.len();
            let lines: Vec<_> = lines.iter().map(|l| json!({ "tag": hex::encode(l.tag), "hash": hex::encode(l.hash), "time_ms": l.time_ms })).collect();
            match self.http.post(format!("{}/v1/stamped", self.settings.log_url)).bearer_auth(&self.settings.log_token).json(&json!({ "lines": lines, "until_ms": (last && all).then_some(until) })).send().await {
                Ok(r) if r.status().is_success() => all &= r.json::<Value>().await.is_ok_and(|v| v["not_placed"] == 0),
                Ok(r) => tracing::warn!(status = r.status().as_u16(), lines = lines.len(), "the log did not take stamped lines"),
                Err(e) => {
                    tracing::warn!(lines = lines.len(), "handing the log stamped lines: {e}");
                    return;
                }
            }
        }
    }

    /// Whether the gate can read and write what it keeps.
    ///
    /// # Errors
    ///
    /// If it cannot.
    pub fn check(&self) -> anyhow::Result<()> {
        let inner = self.inner();
        inner.copy.size()?;
        // Takes the lock to write, and writes nothing.
        inner.db.execute("DELETE FROM signed WHERE id = 0", [])?;
        Ok(())
    }

    /// Brings the copy to the last state the gate signed. Lines taken for a
    /// state it then did not sign are dropped; ones that are missing are
    /// fetched from the log and must hash to the state signed.
    async fn catch_up(&self, signed: Option<CheckpointState>) -> anyhow::Result<()> {
        let to = signed.map_or(0, |s| s.size);
        let mut have = self.inner().copy.size()?;
        if have > to {
            self.inner().copy.truncate(to)?;
        }
        let Some(signed) = signed.filter(|_| have < to) else { return Ok(()) };
        tracing::warn!(have, to, "the copy is shorter than what this gate signed; taking the missing lines from the log");
        while have < to {
            // Kept as they come, so that a long way is not begun again.
            let lines = self.fetch_some(have, to).await?;
            have += lines.len() as u64;
            self.inner().copy.append(&lines)?;
        }
        let mut inner = self.inner();
        if inner.copy.root(to)? != signed.hash {
            inner.copy.truncate(0)?;
            anyhow::bail!("the log's lines do not hash to the state of size {to} this gate signed");
        }
        Ok(())
    }

    /// `add-checkpoint`: the log asks for the gate's signature on a state.
    pub async fn add_checkpoint(&self, body: &[u8]) -> Response {
        let Ok(request) = validate_add_checkpoint_request(body) else { return text(StatusCode::BAD_REQUEST, "not an add-checkpoint request") };
        let (old_size, proof, note, checkpoint) = request.into_parts();
        if checkpoint.origin() != self.settings.log_origin {
            return text(StatusCode::NOT_FOUND, "not a log this gate signs for");
        }
        let log = verifier(&self.settings.log_vkey).expect("checked when the gate opened");
        if verify_trusted_checkpoint_signature(&note, &VerifierList::new(vec![Box::new(log)])).is_err() {
            return text(StatusCode::FORBIDDEN, "the state is not signed by the log");
        }

        let _turn = self.turn.lock().await;
        let current = match self.signed() {
            Ok(c) => c,
            Err(e) => return text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        let new = CheckpointState { size: checkpoint.size(), hash: *checkpoint.hash() };
        match validate_checkpoint_transition(current, old_size, new, &proof) {
            Ok(()) => {}
            Err(CheckpointTransitionError::OldSizeMismatch) => {
                return (StatusCode::CONFLICT, [(header::CONTENT_TYPE, CONTENT_TYPE_TLOG_SIZE)], format!("{}\n", current.map_or(0, |c| c.size))).into_response();
            }
            Err(e) => return text(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
        }
        let had = current.map_or(0, |c| c.size);
        if let Err(e) = self.catch_up(current).await {
            tracing::error!("the gate's copy of the log: {e}");
            return text(StatusCode::INTERNAL_SERVER_ERROR, format!("the gate's copy of the log: {e}"));
        }

        // Take the new lines, and check they are what the log signed for.
        if new.size > had {
            let lines = match self.fetch(had, new.size).await {
                Ok(l) => l,
                Err(e) => return text(StatusCode::BAD_GATEWAY, format!("fetching the log's lines: {e}")),
            };
            let taken = (|| {
                let mut inner = self.inner();
                inner.copy.append(&lines)?;
                inner.copy.root(new.size)
            })();
            match taken {
                Ok(root) if root == new.hash => {}
                Ok(_) => return self.refuse(had, StatusCode::UNPROCESSABLE_ENTITY, "the log's lines do not hash to the state it signed"),
                Err(e) => return self.refuse(had, StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }

        // Every line stamped long enough ago must be in the copy.
        let now = now_ms();
        let outstanding = match self.outstanding() {
            Ok(o) => o,
            Err(e) => return self.refuse(had, StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        };
        let mut missing = 0;
        for line in outstanding {
            // This very line: others in the log may carry its tag.
            let found = self.inner().copy.find_line(&line).ok().flatten();
            match found {
                Some(index) => {
                    let _ = self.inner().db.execute("UPDATE stamps SET idx = ?2 WHERE tag = ?1", params![line.tag.as_slice(), int(index)]);
                }
                None if now.saturating_sub(line.time_ms) > self.settings.grace.as_millis() as u64 => missing += 1,
                None => {}
            }
        }
        if missing > 0 {
            tracing::warn!(missing, size = new.size, "not signing: the log has not included lines this gate stamped");
            return self.refuse(had, StatusCode::FORBIDDEN, &format!("{missing} stamped line(s) are not in the log"));
        }

        let signature = match self.key.signer.sign(now, &checkpoint) {
            Ok(s) => s,
            Err(e) => return self.refuse(had, StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        };
        // A variable of its own: refusing takes the lock again.
        let kept = self.inner().db.execute("INSERT INTO signed (id, size, hash) VALUES (1, ?1, ?2) ON CONFLICT (id) DO UPDATE SET size = ?1, hash = ?2", params![int(new.size), new.hash.0.as_slice()]);
        if let Err(e) = kept {
            return self.refuse(had, StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
        (StatusCode::OK, serialize_add_checkpoint_response(&[signature])).into_response()
    }

    /// Refuses a state, dropping the lines taken for it.
    fn refuse(&self, had: u64, status: StatusCode, why: &str) -> Response {
        if let Err(e) = self.inner().copy.truncate(had) {
            tracing::error!("dropping unchecked lines: {e}");
        }
        text(status, why)
    }

    async fn fetch(&self, from: u64, to: u64) -> anyhow::Result<Vec<Line>> {
        let mut lines = Vec::new();
        while from + (lines.len() as u64) < to {
            lines.extend(self.fetch_some(from + lines.len() as u64, to).await?);
        }
        Ok(lines)
    }

    /// The log's lines from `at`, as many as it sends at once: one at least,
    /// and none from `to` on.
    async fn fetch_some(&self, at: u64, to: u64) -> anyhow::Result<Vec<Line>> {
        let bytes = self.http.get(format!("{}/v1/lines?from={at}&to={to}", self.settings.log_url)).send().await?.error_for_status()?.bytes().await?;
        anyhow::ensure!(!bytes.is_empty() && bytes.len() % LINE_LEN == 0, "the log sent {} bytes for lines {at} to {to}", bytes.len());
        anyhow::ensure!((bytes.len() / LINE_LEN) as u64 <= to - at, "the log sent more lines than asked for");
        bytes.chunks(LINE_LEN).zip(at..).map(|(chunk, n)| Line::from_bytes(chunk).ok_or_else(|| anyhow::anyhow!("line {n} is not a line"))).collect()
    }
}

/// Well only if the gate can use what it keeps, and soon.
async fn healthz(gate: std::sync::Arc<Gate>) -> Response {
    let check = tokio::task::spawn_blocking(move || gate.check());
    match tokio::time::timeout(Duration::from_secs(3), check).await {
        Ok(Ok(Ok(()))) => "ok".into_response(),
        Ok(Ok(Err(e))) => text(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        _ => text(StatusCode::SERVICE_UNAVAILABLE, "the gate is stuck"),
    }
}

#[derive(Deserialize)]
struct Stamp {
    /// 32 bytes, hex.
    tag: String,
    /// 32 bytes, hex.
    hash: String,
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}

pub fn router(gate: std::sync::Arc<Gate>) -> Router {
    Router::new()
        .route("/healthz", get(|State(g): State<std::sync::Arc<Gate>>| healthz(g)))
        .route("/v1/keys", get(|State(g): State<std::sync::Arc<Gate>>| async move { Json(json!({ "gate": g.verifier_key(), "log": g.settings.log_origin, "grace_secs": g.settings.grace.as_secs() })) }))
        .route("/add-checkpoint", post(|State(g): State<std::sync::Arc<Gate>>, body: Bytes| async move { g.add_checkpoint(&body).await }))
        .route(
            "/v1/stamp",
            post(|State(g): State<std::sync::Arc<Gate>>, Json(b): Json<Stamp>| async move {
                let (Some(tag), Some(hash)) = (hex32(&b.tag), hex32(&b.hash)) else {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "error": "bad_request", "detail": "tag and hash are 32 bytes each, in hex" }))).into_response();
                };
                match g.stamp(tag, hash) {
                    Ok(Some(line)) => {
                        let again = g.clone();
                        tokio::spawn(async move { again.hand_over().await });
                        Json(json!({ "time_ms": line.time_ms, "line": BASE64_STANDARD.encode(line.to_bytes()), "include_within_secs": g.settings.grace.as_secs() })).into_response()
                    }
                    Ok(None) => (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": "busy", "detail": "too many stamps this minute; ask again shortly" }))).into_response(),
                    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "unavailable", "detail": e.to_string() }))).into_response(),
                }
            }),
        )
        .with_state(gate)
}
