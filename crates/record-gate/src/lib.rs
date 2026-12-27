//! The gate (docs/design.md, "Countersigners" and "A refused dispute").
//!
//! The gate is a countersigner that keeps its own copy of the log. It signs
//! a state of the log only when
//!
//! 1. the log signed it, and it extends the last state the gate signed;
//! 2. the gate has fetched every line up to that state and they hash to it;
//! 3. every line the gate stamped more than a minute ago is among them;
//! 4. every stamped line among the new ones is one the gate stamped, and
//!    every other is dated between the last state it signed and now.
//!
//! Anyone can ask the gate to stamp a line: a tag and a hash, to which the
//! gate adds its time and its signature. Who signs in has a share of stamps
//! that strangers cannot use up ([`limits`]). The gate hands the line to the
//! log. A log that will
//! not include it gets no more signatures from the gate, so it cannot
//! publish anything, and everyone can see that it stopped.
//!
//! Anyone can also ask which lines carry some tags (`POST /v1/find`): with a
//! deal's key a reader so learns whether the record left something out.
//!
//! To the log the gate looks like a witness: `POST /add-checkpoint`, as in
//! C2SP tlog-witness. The gate fetches lines from the log's `/v1/lines`
//! rather than being sent them (tlog-mirror's `add-entries`): what it checks
//! is the same.

pub mod limits;

use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::prelude::*;
use record_core::find::{self, Found, Line64, SignedAnswer};
use record_core::keys::{key, verifier, Key};
use record_core::receipt::CLOCKS_MS;
use record_core::{Hash, Kind, Line, Trust, LINE_LEN};
use record_log::log::Log;
use record_log::signed::Verify;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use signed_note::VerifierList;
use tlog_checkpoint::CheckpointSigner;
use limits::{Asker, Limits, Used};
use tlog_witness::{serialize_add_checkpoint_response, validate_add_checkpoint_request, validate_checkpoint_transition, verify_trusted_checkpoint_signature, CheckpointState, CheckpointTransitionError, CONTENT_TYPE_TLOG_SIZE};

/// How long the log has to include a stamped line before the gate stops
/// signing its states.
pub const GRACE: Duration = Duration::from_secs(60);

/// How long checking who asks may take; then the asker counts as a stranger.
const SIGN_IN_WITHIN: Duration = Duration::from_secs(8);

/// How many stamped lines go to the log in one request; it takes 1000.
const HAND_OVER: usize = 500;

/// The most lines the gate takes in one answer of the log's.
const LINES_AT_ONCE: u64 = 1 << 20;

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
    /// How long this gate signed nothing before the log may call it a pause.
    pub pause_over: Duration,
    pub limits: Limits,
    /// Checks who asks for a stamp. `None`: everyone is a stranger.
    pub sign_in: Option<Verify>,
    /// Stamped lines at places before this one are taken for this gate's own
    /// though it does not know them. Only for a gate that lost its data.
    pub lost_stamps_below: u64,
}

/// What an asker signs in with, for the log's address: its access key signs
/// the tag and hash ([`record_core::stamp::ask`]), so that nobody else can
/// use it for another stamp.
#[derive(Debug, Clone, Deserialize)]
pub struct SignIn {
    pub presentation: String,
    pub signature: String,
}

pub struct Gate {
    key: Key,
    settings: Settings,
    http: reqwest::Client,
    /// One state is considered at a time. States the log signed up to this
    /// time are not signed any more: the log was told what came before it.
    turn: tokio::sync::Mutex<u64>,
    /// Stamped lines are handed over by one caller at a time.
    handing: tokio::sync::Mutex<()>,
    /// Rung when there is a line to hand over.
    stamped: tokio::sync::Notify,
    log: Trust,
    inner: Mutex<Inner>,
}

struct Inner {
    /// The gate's copy of the log's lines: as long as the last state the gate
    /// signed, once [`Gate::catch_up`] has run.
    copy: Log,
    db: Connection,
    used: Used,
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
        let log = Trust::new(&settings.log_vkey, &[]).map_err(|e| anyhow::anyhow!("the log's verifier key: {e}"))?;
        // The copy is kept with the log's own code; it signs nothing.
        let copy = Log::open(&dir.join("copy.sqlite"), &dir.join("copy"), record_core::keys::key(&settings.name, &settings.seed).map_err(|e| anyhow::anyhow!("{e}"))?)?;
        let db = Connection::open(dir.join("gate.sqlite"))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "FULL")?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS signed (id INTEGER PRIMARY KEY CHECK (id = 1), size INTEGER NOT NULL, hash BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS stamps (
               tag BLOB NOT NULL,
               hash BLOB NOT NULL,
               time_ms INTEGER NOT NULL,
               idx INTEGER,
               signature BLOB,
               PRIMARY KEY (tag, hash)
             );",
        )?;
        // Until 2026-12 a tag was stamped once, so that one party of a deal
        // could take the place of the other's dispute.
        if db.query_row("SELECT COUNT(*) FROM pragma_table_info('stamps') WHERE pk > 0", [], |r| r.get::<_, i64>(0))? == 1 {
            db.execute_batch(
                "BEGIN;
                 ALTER TABLE stamps RENAME TO stamps_by_tag;
                 CREATE TABLE stamps (tag BLOB NOT NULL, hash BLOB NOT NULL, time_ms INTEGER NOT NULL, idx INTEGER, signature BLOB, PRIMARY KEY (tag, hash));
                 INSERT INTO stamps (tag, hash, time_ms, idx) SELECT tag, hash, time_ms, idx FROM stamps_by_tag;
                 DROP TABLE stamps_by_tag;
                 COMMIT;",
            )?;
        }
        // When the log had signed the state, by its own word.
        if !db.query_row("SELECT EXISTS (SELECT 1 FROM pragma_table_info('signed') WHERE name = 'time_ms')", [], |r| r.get::<_, bool>(0))? {
            db.execute_batch("ALTER TABLE signed ADD COLUMN time_ms INTEGER")?;
        }
        let gate = Self { key, settings, http: reqwest::Client::builder().timeout(Duration::from_secs(10)).build()?, turn: tokio::sync::Mutex::new(0), handing: tokio::sync::Mutex::new(()), stamped: tokio::sync::Notify::new(), log, inner: Mutex::new(Inner { copy, db, used: Used::default() }) };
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

    /// When the log had signed the state that this gate signed last. The log
    /// asks at `before_ms`, to say a pause that began then. That line stays in
    /// the log for good, so the answer must stay true: a request that hung
    /// somewhere, with a state from before the question, is refused later.
    async fn last(&self, before_ms: u64) -> anyhow::Result<Option<u64>> {
        let mut told = self.turn.lock().await;
        *told = (*told).max(before_ms.min(now_ms() + CLOCKS_MS) / 1000 * 1000);
        let at: Option<i64> = self.inner().db.query_row("SELECT time_ms FROM signed WHERE id = 1", [], |r| r.get(0)).optional()?.flatten();
        Ok(at.map(|t| t as u64))
    }

    /// Stamps a line: gives the tag and hash the gate's time, and keeps it
    /// until the log has included it. Asking again for the same two answers
    /// with the line as it was stamped, and costs nothing. `None` when the
    /// asker has no stamps left for now.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn stamp(&self, tag: [u8; 32], hash: [u8; 32], by: &Asker) -> anyhow::Result<Option<Line>> {
        let mut inner = self.inner();
        if let Some(time_ms) = stamped_at(&inner.db, &tag, &hash)? {
            return Ok(Some(Line { kind: Kind::Stamped, time_ms, tag, hash }));
        }
        let now = now_ms();
        if !inner.used.take(by, &self.settings.limits, now) {
            return Ok(None);
        }
        inner.db.execute("INSERT INTO stamps (tag, hash, time_ms) VALUES (?1, ?2, ?3)", params![tag.as_slice(), hash.as_slice(), int(now)])?;
        self.stamped.notify_one();
        Ok(Some(Line { kind: Kind::Stamped, time_ms: now, tag, hash }))
    }

    /// The gate's signature on a line it stamped, made once and kept: lines
    /// that wait are handed over again and again.
    fn signature(&self, line: &Line) -> Vec<u8> {
        let of = params![line.tag.as_slice(), line.hash.as_slice()];
        let kept: Option<Vec<u8>> = self.inner().db.query_row("SELECT signature FROM stamps WHERE tag = ?1 AND hash = ?2", of, |r| r.get(0)).ok().flatten();
        kept.unwrap_or_else(|| {
            let made = self.key.stamp(line);
            // If it cannot be kept, it is made again the next time.
            let _ = self.inner().db.execute("UPDATE stamps SET signature = ?3 WHERE tag = ?1 AND hash = ?2", params![line.tag.as_slice(), line.hash.as_slice(), made]);
            made
        })
    }

    /// Who asks to have `tag` and `hash` stamped. A sign-in that does not
    /// check, or cannot be checked now, leaves the asker a stranger: a gate
    /// is there for when other things fail.
    pub async fn asker(&self, address: String, sign_in: Option<&SignIn>, tag: &[u8; 32], hash: &[u8; 32]) -> Asker {
        let (Some(s), Some(verify)) = (sign_in, &self.settings.sign_in) else { return Asker::Address(address) };
        if !self.inner().used.may_check(&address, &self.settings.limits, now_ms()) {
            return Asker::Address(address);
        }
        match tokio::time::timeout(SIGN_IN_WITHIN, verify.presentation(&s.presentation)).await {
            Ok(Ok(who)) => {
                let signed = BASE64_URL_SAFE_NO_PAD.decode(&s.signature).is_ok_and(|sig| who.access_key.verify(&record_core::stamp::ask(tag, hash), &sig).is_ok());
                if signed && who.may("record:write") {
                    return Asker::Person(who.person);
                }
            }
            Ok(Err(e)) => tracing::warn!("a sign-in does not check: {e}"),
            Err(_) => tracing::warn!("a sign-in could not be checked in time"),
        }
        Asker::Address(address)
    }

    /// Which lines carry these tags, in the last state this gate signed and
    /// among those it stamped since. Signed by the gate.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn find(&self, nonce: &[u8; 32], tags: &[[u8; 32]]) -> anyhow::Result<SignedAnswer> {
        let found = {
            let inner = self.inner();
            // The copy may hold lines taken for a state not signed yet.
            let size = inner.db.query_row("SELECT size FROM signed WHERE id = 1", [], |r| r.get::<_, i64>(0)).optional()?.unwrap_or(0) as u64;
            let mut lines = Vec::new();
            for tag in tags {
                let mut there = inner.copy.stamped(tag)?;
                there.extend(inner.copy.find_entry(tag)?);
                there.retain(|(index, _)| *index < size);
                for (index, line) in &there {
                    lines.push(Line64::new(Some(*index), inner.copy.placed_ms(*index)?.unwrap_or(line.time_ms), line));
                }
                let mut st = inner.db.prepare_cached("SELECT hash, time_ms FROM stamps WHERE tag = ?1 ORDER BY time_ms")?;
                for row in st.query_map(params![tag.as_slice()], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))? {
                    let (hash, time_ms) = row?;
                    let Ok(hash) = hash.try_into() else { continue };
                    let line = Line { kind: Kind::Stamped, time_ms: time_ms as u64, tag: *tag, hash };
                    if !there.iter().any(|(_, l)| *l == line) {
                        lines.push(Line64::new(None, line.time_ms, &line));
                    }
                }
            }
            let pauses = inner.copy.pauses()?.iter().filter(|(index, _)| *index < size).count() as u64;
            Found { asked: find::asked(nonce, tags), time_ms: now_ms(), size, pauses, lines }
        };
        let answer = serde_json::to_string(&found)?;
        let signature = BASE64_STANDARD.encode(self.key.found(&answer));
        Ok(SignedAnswer { answer, signature })
    }

    /// Hands lines over as they are stamped, a few at once, and every three
    /// seconds in any case. Runs for ever.
    pub async fn keep_handing_over(&self) {
        loop {
            let _ = tokio::time::timeout(Duration::from_secs(3), self.stamped.notified()).await;
            self.hand_over().await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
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
            let lines: Vec<_> = lines.iter().map(|l| json!({ "tag": hex::encode(l.tag), "hash": hex::encode(l.hash), "time_ms": l.time_ms, "signature": BASE64_STANDARD.encode(self.signature(l)) })).collect();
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

        // The log says when it signed. Were that hours ago, or ahead, the
        // lines that follow could be dated so too.
        let log_time = match self.log.open_state(&note.to_bytes()) {
            Ok((_, signed_at)) => signed_at.first().map_or(0, |(_, at)| *at),
            Err(e) => return text(StatusCode::FORBIDDEN, e.to_string()),
        };
        if log_time.abs_diff(now_ms()) > CLOCKS_MS {
            return text(StatusCode::FORBIDDEN, "the state was not signed just now, by this gate's clock");
        }

        let told = self.turn.lock().await;
        if log_time <= *told {
            return text(StatusCode::FORBIDDEN, "the state was signed before the log asked when this gate signed last");
        }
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
            match self.not_as_it_was(&lines, had) {
                Ok(None) => {}
                Ok(Some(why)) => {
                    tracing::error!(from = had, to = new.size, "not signing: {why}");
                    return text(StatusCode::FORBIDDEN, why);
                }
                Err(e) => return text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            }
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
                    let _ = self.inner().db.execute("UPDATE stamps SET idx = ?3 WHERE tag = ?1 AND hash = ?2", params![line.tag.as_slice(), line.hash.as_slice(), int(index)]);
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
        let kept = self.inner().db.execute("INSERT INTO signed (id, size, hash, time_ms) VALUES (1, ?1, ?2, ?3) ON CONFLICT (id) DO UPDATE SET size = ?1, hash = ?2, time_ms = ?3", params![int(new.size), new.hash.0.as_slice(), int(log_time)]);
        if let Err(e) = kept {
            return self.refuse(had, StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
        (StatusCode::OK, serialize_add_checkpoint_response(&[signature])).into_response()
    }

    /// What is wrong with the log's lines from `first` on, which follow the
    /// last state this gate signed: a stamp that is not this gate's, or a
    /// time at which the line cannot have been placed.
    fn not_as_it_was(&self, lines: &[Line], first: u64) -> anyhow::Result<Option<String>> {
        let inner = self.inner();
        let before: Option<i64> = inner.db.query_row("SELECT time_ms FROM signed WHERE id = 1", [], |r| r.get(0)).optional()?.flatten();
        // Placed after the log signed the state before, and in order.
        let from = before.map_or(0, |t| (t as u64).saturating_sub(CLOCKS_MS));
        let (mut last, until) = (inner.copy.last_entry_ms()?, now_ms() + CLOCKS_MS);
        let mut paused_until = inner.copy.pauses()?.last().map_or(0, |(_, p)| p.end_ms);
        for (line, index) in lines.iter().zip(first..) {
            if line.kind == Kind::Stamped {
                if index >= self.settings.lost_stamps_below && stamped_at(&inner.db, &line.tag, &line.hash)? != Some(line.time_ms) {
                    return Ok(Some(format!("line {index} is stamped, and not by this gate")));
                }
                continue;
            }
            if line.time_ms < last.max(from) || line.time_ms > until {
                return Ok(Some(format!("line {index} is dated {}, when it cannot have been placed", line.time_ms)));
            }
            if let Some(p) = line.pause() {
                // Only what this gate saw itself: it signed no state then.
                let true_from = before.map(|t| (t as u64).max(paused_until));
                if true_from.is_none_or(|from| p.start_ms < from) || p.end_ms.saturating_sub(p.start_ms) <= self.settings.pause_over.as_millis() as u64 {
                    return Ok(Some(format!("line {index} says a pause from {} to {}, and this gate signed a state meanwhile", p.start_ms, p.end_ms)));
                }
                paused_until = p.end_ms;
            }
            last = line.time_ms;
        }
        Ok(None)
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
        let mut res = self.http.get(format!("{}/v1/lines?from={at}&to={to}", self.settings.log_url)).send().await?.error_for_status()?;
        let most = (to - at).min(LINES_AT_ONCE) as usize * LINE_LEN;
        let mut bytes = Vec::new();
        while let Some(chunk) = res.chunk().await? {
            anyhow::ensure!(bytes.len() + chunk.len() <= most, "the log sent more lines than asked for");
            bytes.extend_from_slice(&chunk);
        }
        anyhow::ensure!(!bytes.is_empty() && bytes.len() % LINE_LEN == 0, "the log sent {} bytes for lines {at} to {to}", bytes.len());
        bytes.chunks(LINE_LEN).zip(at..).map(|(chunk, n)| Line::from_bytes(chunk).ok_or_else(|| anyhow::anyhow!("line {n} is not a line"))).collect()
    }
}

/// When this gate stamped these two, if it did.
fn stamped_at(db: &Connection, tag: &[u8; 32], hash: &[u8; 32]) -> rusqlite::Result<Option<u64>> {
    let at: Option<i64> = db.query_row("SELECT time_ms FROM stamps WHERE tag = ?1 AND hash = ?2", params![tag.as_slice(), hash.as_slice()], |r| r.get(0)).optional()?;
    Ok(at.map(|t| t as u64))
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
struct Asked {
    before: u64,
}

#[derive(Deserialize)]
struct Stamp {
    /// 32 bytes, hex.
    tag: String,
    /// 32 bytes, hex.
    hash: String,
    #[serde(flatten)]
    sign_in: Option<SignIn>,
}

#[derive(Deserialize)]
struct Find {
    /// 32 bytes, hex: the answer names it, so an older one is of no use.
    nonce: String,
    /// 32 bytes each, hex; [`find::TAGS`] at most.
    tags: Vec<String>,
}

/// The question in `POST /v1/find`, if it is one.
fn question(f: &Find) -> Option<([u8; 32], Vec<[u8; 32]>)> {
    let tags = (f.tags.len() <= find::TAGS).then(|| f.tags.iter().map(|t| hex32(t)).collect::<Option<Vec<_>>>())??;
    Some((hex32(&f.nonce)?, tags))
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}

pub fn router(gate: std::sync::Arc<Gate>) -> Router {
    Router::new()
        .route("/healthz", get(|State(g): State<std::sync::Arc<Gate>>| healthz(g)))
        .route("/v1/keys", get(|State(g): State<std::sync::Arc<Gate>>| async move { Json(json!({ "gate": g.verifier_key(), "log": g.settings.log_origin, "grace_secs": g.settings.grace.as_secs() })) }))
        .route("/v1/last", get(|State(g): State<std::sync::Arc<Gate>>, headers: HeaderMap, Query(q): Query<Asked>| async move {
            // Only the log: the answer binds the gate.
            let token = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or_default();
            if g.settings.log_token.is_empty() || !record_log::http::same_secret(token, &g.settings.log_token) {
                return text(StatusCode::UNAUTHORIZED, "only the log asks this");
            }
            g.last(q.before).await.map_or_else(|e| text(StatusCode::SERVICE_UNAVAILABLE, e.to_string()), |t| Json(json!({ "time_ms": t })).into_response())
        }))
        .route("/add-checkpoint", post(|State(g): State<std::sync::Arc<Gate>>, body: Bytes| async move { g.add_checkpoint(&body).await }))
        .route(
            "/v1/find",
            post(|State(g): State<std::sync::Arc<Gate>>, Json(f): Json<Find>| async move {
                let Some((nonce, tags)) = question(&f) else {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "error": "bad_request", "detail": format!("nonce and tags are 32 bytes each, in hex; {} tags at most", find::TAGS) }))).into_response();
                };
                match tokio::task::spawn_blocking(move || g.find(&nonce, &tags)).await {
                    Ok(Ok(said)) => Json(said).into_response(),
                    Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "unavailable", "detail": e.to_string() }))).into_response(),
                    Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "unavailable", "detail": "the lookup did not finish" }))).into_response(),
                }
            }),
        )
        .route(
            "/v1/stamp",
            post(|State(g): State<std::sync::Arc<Gate>>, headers: HeaderMap, Json(b): Json<Stamp>| async move {
                let (Some(tag), Some(hash)) = (hex32(&b.tag), hex32(&b.hash)) else {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "error": "bad_request", "detail": "tag and hash are 32 bytes each, in hex" }))).into_response();
                };
                let address = limits::address(headers.get_all("x-forwarded-for").iter().next_back().and_then(|v| v.to_str().ok()));
                let by = g.asker(address, b.sign_in.as_ref(), &tag, &hash).await;
                let signed_in = matches!(by, Asker::Person(_));
                match g.stamp(tag, hash, &by) {
                    Ok(Some(line)) => {
                        Json(json!({ "time_ms": line.time_ms, "line": BASE64_STANDARD.encode(line.to_bytes()), "signature": BASE64_STANDARD.encode(g.signature(&line)), "signed_in": signed_in, "include_within_secs": g.settings.grace.as_secs() })).into_response()
                    }
                    Ok(None) => (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": "too_many", "signed_in": signed_in, "detail": if signed_in { "you had many stamps just now; ask again in a minute" } else { "too many stamps for those not signed in; sign in, or ask again in a minute" } }))).into_response(),
                    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "unavailable", "detail": e.to_string() }))).into_response(),
                }
            }),
        )
        .with_state(gate)
}
