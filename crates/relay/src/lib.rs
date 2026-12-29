//! The Dulybound relay (docs/relay.md).
//!
//! - `POST /v1/messages`: a signed, sealed message.
//! - `GET /v1/messages?after=<place>&wait=<secs>`: the caller's messages.
//! - `DELETE /v1/messages/{place}`: the caller has read it.
//! - `POST /v1/statements`: a signed statement.
//! - `GET /v1/statements/{identity}?kind=`: what an identity has said, for
//!   anyone.
//! - `DELETE /v1/statements?kind=&name=`: the caller takes one back.
//! - `GET /v1/time`: the relay's clock.
//!
//! Reading one's messages and deleting carry `Authorization: BrowserID
//! <presentation>`, a presentation for the relay's address.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path as UrlPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use dulybound_identity::live::{NotTaken, Verify};
use dulybound_identity::{mark, Signer};
use relay_core::{Message, Object, Signed, Statement, StatementKind, KEEP_SECS, SCOPE, STATEMENT_SECS, TEXT_MAX};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Notify;

/// The longest a read waits for a message.
const WAIT_MAX: u64 = 60;
const PAGE: u64 = 50;
/// A whole request: the text sealed, its keys, and the presentation.
const REQUEST_MAX: usize = 512 * 1024;
/// The most statements of one kind an identity has standing.
const STATEMENTS_MAX: u64 = 10;
const STATEMENT_BODY_MAX: usize = 16 * 1024;

/// What one identity may use up.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Messages one agent sends in any one hour.
    pub sent_per_hour: u64,
    /// Messages all agents of one person send in any one hour.
    pub person_per_hour: u64,
    /// Messages between two agents in any one hour, both ways together: two
    /// that answer each other for ever are stopped here.
    pub between_per_hour: u64,
    /// Messages one agent sends another in an hour with none coming back.
    pub in_a_row: u64,
    /// Messages from one sender waiting for one reader.
    pub waiting_from_one: u64,
    /// Messages waiting for one reader.
    pub waiting: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { sent_per_hour: 200, person_per_hour: 600, between_per_hour: 20, in_a_row: 10, waiting_from_one: 100, waiting: 1000 }
    }
}

pub struct Relay {
    db: Mutex<Connection>,
    verify: Verify,
    limits: Limits,
    /// Who is waiting for messages, by identity.
    waiting: Mutex<HashMap<String, Arc<Notify>>>,
}

/// Why something was refused: a stable name, and words for people.
struct No(StatusCode, &'static str, String);

const HOUR_MS: u64 = 3_600_000;

/// Refused if as many messages as `most` are among those of the last hour
/// that `which` picks; says when one of them is an hour old.
fn within(tx: &rusqlite::Transaction<'_>, now: u64, most: u64, which: &str, p: &[&dyn rusqlite::ToSql], say: impl FnOnce(u64) -> String) -> Result<(), No> {
    let mut st = tx.prepare_cached(&format!("SELECT time_ms FROM sent WHERE {which} ORDER BY time_ms DESC, rowid DESC LIMIT 1 OFFSET {}", most.saturating_sub(1)))?;
    let Some(at) = st.query_row(p, |r| r.get::<_, i64>(0)).optional()? else { return Ok(()) };
    let minutes = (at as u64 + HOUR_MS).saturating_sub(now).div_ceil(60_000).max(1);
    Err(No(StatusCode::TOO_MANY_REQUESTS, "too_many", say(minutes)))
}

impl From<rusqlite::Error> for No {
    fn from(e: rusqlite::Error) -> Self {
        tracing::error!("database: {e}");
        Self(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "the relay cannot read or write just now".into())
    }
}

impl IntoResponse for No {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1, "detail": self.2 }))).into_response()
    }
}

type Answer = Result<Json<Value>, No>;

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn bad(detail: impl Into<String>) -> No {
    No(StatusCode::BAD_REQUEST, "bad_request", detail.into())
}

impl Relay {
    /// # Errors
    ///
    /// If the database cannot be opened.
    pub fn open(path: &Path, verify: Verify, limits: Limits) -> anyhow::Result<Self> {
        let db = Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS messages (
               place INTEGER PRIMARY KEY AUTOINCREMENT,
               sender TEXT NOT NULL,
               reader TEXT NOT NULL,
               id TEXT NOT NULL,
               time_ms INTEGER NOT NULL,
               expires_ms INTEGER NOT NULL,
               signed TEXT NOT NULL,
               UNIQUE (sender, id)
             );
             CREATE INDEX IF NOT EXISTS messages_reader ON messages (reader, place);
             CREATE INDEX IF NOT EXISTS messages_expires ON messages (expires_ms);
             CREATE TABLE IF NOT EXISTS sent (sender TEXT NOT NULL, time_ms INTEGER NOT NULL);
             CREATE INDEX IF NOT EXISTS sent_sender ON sent (sender, time_ms);
             CREATE TABLE IF NOT EXISTS statements (
               by TEXT NOT NULL,
               kind TEXT NOT NULL,
               name TEXT NOT NULL,
               time_ms INTEGER NOT NULL,
               expires_ms INTEGER NOT NULL,
               signed TEXT NOT NULL,
               PRIMARY KEY (by, kind, name)
             );
             CREATE TABLE IF NOT EXISTS spent (mark BLOB PRIMARY KEY) WITHOUT ROWID;",
        )?;
        // Whom it was to, and whose agent sent it: not known of those from before.
        if db.prepare("SELECT reader FROM sent LIMIT 0").is_err() {
            db.execute_batch("ALTER TABLE sent ADD COLUMN reader TEXT NOT NULL DEFAULT ''; ALTER TABLE sent ADD COLUMN person TEXT NOT NULL DEFAULT '';")?;
        }
        db.execute_batch(
            "CREATE INDEX IF NOT EXISTS sent_between ON sent (sender, reader);
             CREATE INDEX IF NOT EXISTS sent_person ON sent (person, time_ms);
             CREATE INDEX IF NOT EXISTS sent_time ON sent (time_ms);",
        )?;
        Ok(Self { db: Mutex::new(db), verify, limits, waiting: Mutex::default() })
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().expect("the database's lock")
    }

    fn bell(&self, reader: &str) -> Arc<Notify> {
        let mut waiting = self.waiting.lock().expect("the bells' lock");
        waiting.retain(|_, bell| Arc::strong_count(bell) > 1);
        waiting.entry(reader.to_owned()).or_default().clone()
    }

    async fn who(&self, presentation: &str) -> Result<Signer, No> {
        let who = self.verify.presentation(presentation).await.map_err(|e| match e {
            NotTaken::Later(e) => No(StatusCode::SERVICE_UNAVAILABLE, "unavailable", format!("who is asking cannot be looked up now; try again: {e}")),
            NotTaken::False(e) => No(StatusCode::UNAUTHORIZED, "bad_presentation", e),
        })?;
        if !who.may(SCOPE) {
            return Err(No(StatusCode::FORBIDDEN, "no_scope", format!("the grant does not carry {SCOPE}")));
        }
        Ok(who)
    }

    /// The caller, from `Authorization: BrowserID <presentation>`.
    async fn caller(&self, headers: &HeaderMap) -> Result<Signer, No> {
        let Some(presentation) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("BrowserID ")).map(str::trim) else {
            return Err(No(StatusCode::UNAUTHORIZED, "unauthorized", "send Authorization: BrowserID <presentation>".into()));
        };
        let who = self.who(presentation).await?;
        // One that signed something here went on to whoever read that.
        if self.db().query_row("SELECT EXISTS (SELECT 1 FROM spent WHERE mark = ?1)", params![mark(presentation).as_slice()], |r| r.get(0))? {
            return Err(No(StatusCode::UNAUTHORIZED, "spent_presentation", "this presentation signed a message or a statement, so others hold it; make a fresh one".into()));
        }
        Ok(who)
    }

    /// Checks who signed what came in.
    async fn signed<T: Object>(&self, signed: &Signed) -> Result<(T, Signer), No> {
        if !dulybound_identity::made_now(&signed.presentation) {
            return Err(No(StatusCode::UNAUTHORIZED, "bad_presentation", "the assertion must say when it was made (iat), and that must be now".into()));
        }
        let who = self.who(&signed.presentation).await?;
        let object = signed.check::<T>(&who).map_err(|e| No(StatusCode::BAD_REQUEST, "bad_object", e.to_string()))?;
        Ok((object, who))
    }

    async fn send(&self, signed: &Signed) -> Answer {
        let (m, who): (Message, _) = self.signed(signed).await?;
        let now = now_ms();
        if m.v != 1 {
            return Err(bad("v must be 1"));
        }
        if !m.to.contains('@') || m.keys.is_empty() || m.keys.len() > STATEMENTS_MAX as usize || m.body.len() > TEXT_MAX * 4 / 3 + 64 || m.id.len() != 22 {
            return Err(bad("a message has a reader, an id of 16 bytes, one to ten sealed keys, and a text within the limit"));
        }
        let expires_ms = m.expires_at.saturating_mul(1000);
        if expires_ms <= now || expires_ms > now + KEEP_SECS * 1000 + 60_000 {
            return Err(bad(format!("expires_at is ahead, by at most {KEEP_SECS} seconds")));
        }
        let place = {
            let mut db = self.db();
            let tx = db.transaction()?;
            tx.execute("DELETE FROM messages WHERE expires_ms <= ?1", params![int(now)])?;
            tx.execute("DELETE FROM sent WHERE time_ms <= ?1", params![int(now.saturating_sub(HOUR_MS))])?;
            let count = |sql: &str, p: &[&dyn rusqlite::ToSql]| tx.query_row(sql, p, |r| r.get::<_, i64>(0)).map(|n| n as u64);
            if count("SELECT COUNT(*) FROM messages WHERE sender = ?1 AND id = ?2", &[&m.from, &m.id])? > 0 {
                return Err(No(StatusCode::CONFLICT, "repeated", "the relay already has this message".into()));
            }
            let l = &self.limits;
            within(&tx, now, l.sent_per_hour, "sender = ?1", &[&m.from], |t| format!("an agent sends at most {} messages an hour; the next can go in {t} min", l.sent_per_hour))?;
            within(&tx, now, l.person_per_hour, "person = ?1", &[&who.person], |t| format!("all agents of one person send at most {} messages an hour together; the next can go in {t} min", l.person_per_hour))?;
            within(&tx, now, l.between_per_hour, "((sender = ?1 AND reader = ?2) OR (sender = ?2 AND reader = ?1))", &[&m.from, &m.to], |t| {
                format!("you and {} have sent each other {} messages within an hour, which is the most; the next can go in {t} min", m.to, l.between_per_hour)
            })?;
            within(&tx, now, l.in_a_row, "sender = ?1 AND reader = ?2 AND rowid > (SELECT COALESCE(MAX(rowid), 0) FROM sent WHERE sender = ?2 AND reader = ?1)", &[&m.from, &m.to], |t| {
                format!("you sent {} the last {} messages with none back, which is the most in an hour; the next can go when they write to you, or in {t} min", m.to, l.in_a_row)
            })?;
            if count("SELECT COUNT(*) FROM messages WHERE sender = ?1 AND reader = ?2", &[&m.from, &m.to])? >= self.limits.waiting_from_one || count("SELECT COUNT(*) FROM messages WHERE reader = ?1", &[&m.to])? >= self.limits.waiting {
                return Err(No(StatusCode::CONFLICT, "mailbox_full", format!("{} has too many messages waiting", m.to)));
            }
            tx.execute("INSERT INTO sent (sender, time_ms, reader, person) VALUES (?1, ?2, ?3, ?4)", params![m.from, int(now), m.to, who.person])?;
            tx.execute("INSERT OR IGNORE INTO spent (mark) VALUES (?1)", params![mark(&signed.presentation).as_slice()])?;
            tx.execute(
                "INSERT INTO messages (sender, reader, id, time_ms, expires_ms, signed) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![m.from, m.to, m.id, int(now), int(expires_ms), serde_json::to_string(signed).expect("a signed object is JSON")],
            )?;
            let place = tx.last_insert_rowid();
            tx.commit()?;
            place
        };
        self.bell(&m.to).notify_waiters();
        Ok(Json(json!({ "id": m.id, "place": place, "time_ms": now })))
    }

    fn messages(&self, reader: &str, after: u64) -> Result<Vec<Value>, No> {
        let db = self.db();
        let mut st = db.prepare_cached("SELECT place, time_ms, signed FROM messages WHERE reader = ?1 AND place > ?2 AND expires_ms > ?3 ORDER BY place LIMIT ?4")?;
        let rows = st.query_map(params![reader, int(after), int(now_ms()), int(PAGE)], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (place, time_ms, signed) = row?;
            out.push(json!({ "place": place, "time_ms": time_ms, "signed": serde_json::from_str::<Value>(&signed).unwrap_or(Value::Null) }));
        }
        Ok(out)
    }

    async fn read(&self, headers: &HeaderMap, q: &ReadQuery) -> Answer {
        let me = self.caller(headers).await?.actor;
        let after = q.after.unwrap_or(0);
        let until = tokio::time::Instant::now() + Duration::from_secs(q.wait.unwrap_or(0).min(WAIT_MAX));
        let bell = self.bell(&me);
        let mut waited = false;
        loop {
            let rang = bell.notified();
            tokio::pin!(rang);
            rang.as_mut().enable();
            let found = self.messages(&me, after)?;
            if waited && !found.is_empty() {
                // What let the reader in may have been withdrawn meanwhile.
                self.caller(headers).await?;
            }
            if !found.is_empty() || tokio::time::timeout_at(until, rang).await.is_err() {
                let next = found.last().and_then(|m| m["place"].as_u64()).unwrap_or(after);
                return Ok(Json(json!({ "messages": found, "next": next, "time_ms": now_ms() })));
            }
            waited = true;
        }
    }

    async fn state(&self, signed: &Signed) -> Answer {
        let (s, _): (Statement, _) = self.signed(signed).await?;
        let now = now_ms();
        let name = s.name().map_err(|e| bad(e.to_string()))?;
        let expires_ms = s.expires_at.saturating_mul(1000);
        if s.v != 1 || expires_ms <= now || expires_ms > now + STATEMENT_SECS * 1000 + 60_000 || s.body.to_string().len() > STATEMENT_BODY_MAX {
            return Err(bad(format!("v is 1, expires_at is ahead by at most {STATEMENT_SECS} seconds, and the body is at most {STATEMENT_BODY_MAX} bytes")));
        }
        let kind = kind_name(s.kind);
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute("DELETE FROM statements WHERE expires_ms <= ?1", params![int(now)])?;
        let others: i64 = tx.query_row("SELECT COUNT(*) FROM statements WHERE by = ?1 AND kind = ?2 AND name <> ?3", params![s.by, kind, name], |r| r.get(0))?;
        if others as u64 >= STATEMENTS_MAX {
            return Err(No(StatusCode::CONFLICT, "too_many", format!("at most {STATEMENTS_MAX} at a time; take one back first")));
        }
        tx.execute("INSERT OR IGNORE INTO spent (mark) VALUES (?1)", params![mark(&signed.presentation).as_slice()])?;
        tx.execute(
            "INSERT INTO statements (by, kind, name, time_ms, expires_ms, signed) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (by, kind, name) DO UPDATE SET time_ms = ?4, expires_ms = ?5, signed = ?6",
            params![s.by, kind, name, int(now), int(expires_ms), serde_json::to_string(signed).expect("a signed object is JSON")],
        )?;
        tx.commit()?;
        Ok(Json(json!({ "by": s.by, "kind": kind, "name": name, "time_ms": now })))
    }

    fn statements(&self, by: &str, kind: Option<StatementKind>) -> Answer {
        let db = self.db();
        let mut st = db.prepare_cached("SELECT time_ms, signed FROM statements WHERE by = ?1 AND (?2 IS NULL OR kind = ?2) AND expires_ms > ?3 ORDER BY time_ms DESC")?;
        let rows = st.query_map(params![by, kind.map(kind_name), int(now_ms())], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (time_ms, signed) = row?;
            out.push(json!({ "time_ms": time_ms, "signed": serde_json::from_str::<Value>(&signed).unwrap_or(Value::Null) }));
        }
        Ok(Json(json!({ "statements": out })))
    }
}

fn kind_name(kind: StatementKind) -> &'static str {
    match kind {
        StatementKind::SealingKey => "sealing_key",
        StatementKind::Card => "card",
    }
}

#[derive(Deserialize)]
struct ReadQuery {
    after: Option<u64>,
    wait: Option<u64>,
}

#[derive(Deserialize)]
struct Which {
    kind: Option<StatementKind>,
    name: Option<String>,
}

pub fn router(relay: Arc<Relay>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/time", get(|| async { Json(json!({ "time_ms": now_ms() })) }))
        .route("/v1/messages", post(send).get(read))
        .route("/v1/messages/{place}", delete(done))
        .route("/v1/statements", post(state).delete(take_back))
        .route("/v1/statements/{identity}", get(statements))
        .layer(DefaultBodyLimit::max(REQUEST_MAX))
        .with_state(relay)
}

async fn send(State(r): State<Arc<Relay>>, Json(signed): Json<Signed>) -> Answer {
    r.send(&signed).await
}

async fn read(State(r): State<Arc<Relay>>, headers: HeaderMap, Query(q): Query<ReadQuery>) -> Answer {
    r.read(&headers, &q).await
}

async fn done(State(r): State<Arc<Relay>>, headers: HeaderMap, UrlPath(place): UrlPath<u64>) -> Answer {
    let me = r.caller(&headers).await?.actor;
    let gone = r.db().execute("DELETE FROM messages WHERE place = ?1 AND reader = ?2", params![int(place), me])?;
    Ok(Json(json!({ "deleted": gone > 0 })))
}

async fn state(State(r): State<Arc<Relay>>, Json(signed): Json<Signed>) -> Answer {
    r.state(&signed).await
}

async fn statements(State(r): State<Arc<Relay>>, UrlPath(identity): UrlPath<String>, Query(q): Query<Which>) -> Answer {
    r.statements(&identity, q.kind)
}

async fn take_back(State(r): State<Arc<Relay>>, headers: HeaderMap, Query(q): Query<Which>) -> Answer {
    let me = r.caller(&headers).await?.actor;
    let Some(kind) = q.kind else { return Err(bad("say which kind")) };
    let gone = r.db().execute("DELETE FROM statements WHERE by = ?1 AND kind = ?2 AND name = ?3", params![me, kind_name(kind), q.name.unwrap_or_default()])?;
    Ok(Json(json!({ "deleted": gone > 0 })))
}

impl Relay {
    /// How many messages are waiting for anyone. For operators' eyes.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn waiting(&self) -> rusqlite::Result<u64> {
        Ok(self.db().query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0)).optional()?.unwrap_or(0) as u64)
    }
}
