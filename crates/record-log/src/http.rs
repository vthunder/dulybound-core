//! The log over HTTP.
//!
//! Public, for anyone:
//! - `GET /checkpoint`, `GET /tile/...`: the log as C2SP tlog-tiles, served
//!   from the files the log writes.
//! - `GET /v1/keys`: the log's origin and verifier key, and its
//!   countersigners' keys.
//! - `GET /v1/receipt/{index}`: the receipt for a line.
//!
//! - `GET /v1/lines?from=&to=`: lines as they are, 73 bytes each, at most
//!   4096 a time. A gate takes its copy of the log from here.
//!
//! For a gate, with the gate token: `POST /v1/stamped` hands in a line the
//! gate stamped. Handing in the same line again answers with its place.
//! `{"lines": [...]}` hands in up to 1000 at once.
//!
//! For operators, with the admin token: `POST /v1/lines` places a line as it
//! is given. Parties do not write lines; they write entries, which the log
//! checks and turns into lines.

use std::path::PathBuf;

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::prelude::*;
use record_core::{Kind, Line};
use serde::Deserialize;
use serde_json::json;
use tower_http::services::ServeDir;

use crate::sequencer::{Rejected, Sequencer, Standing, Submission};

#[derive(Clone)]
pub struct App {
    pub sequencer: Sequencer,
    /// The countersigners' verifier keys, as text.
    pub countersigners: Vec<String>,
    /// Empty: `POST /v1/lines` is off.
    pub admin_token: String,
    /// Lets a gate hand in the lines it stamped. Empty: off.
    pub gate_token: String,
}

fn refuse(status: StatusCode, error: &str, detail: impl Into<String>) -> Response {
    (status, Json(json!({ "error": error, "detail": detail.into() }))).into_response()
}

pub fn router(app: App, deals: Option<std::sync::Arc<crate::deals::Deals>>, public_dir: PathBuf) -> Router {
    let well = deals.clone();
    let deals = deals.map_or_else(Router::new, crate::deals::router);
    Router::new()
        .route("/healthz", get(move |State(app): State<App>| async move { healthz(&app, well.as_deref()) }))
        .route("/v1/keys", get(keys))
        .route("/v1/receipt/{index}", get(receipt))
        .route("/v1/lines", post(add_line).get(lines))
        .route("/v1/stamped", post(add_stamped))
        .with_state(app)
        .merge(deals)
        .fallback_service(ServeDir::new(public_dir))
}

/// Well only if the log can be read and still takes lines, and the store
/// keeps up with it.
fn healthz(app: &App, deals: Option<&crate::deals::Deals>) -> Response {
    if app.sequencer.is_stopped() {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "stopped", "the log takes no lines");
    }
    if let Standing::Behind(why) = app.sequencer.standing() {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "lines_missing", why);
    }
    if deals.is_some_and(crate::deals::Deals::is_behind) {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "behind", "the store cannot be written");
    }
    match app.sequencer.read(|l| l.size()) {
        Ok(_) => "ok".into_response(),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

async fn keys(State(app): State<App>) -> Response {
    let (origin, log) = app.sequencer.read(|l| (l.origin().to_owned(), l.verifier_key().to_owned()));
    Json(json!({ "origin": origin, "log": log, "countersigners": app.countersigners })).into_response()
}

async fn receipt(State(app): State<App>, Path(index): Path<u64>) -> Response {
    match app.sequencer.read(|l| l.receipt(index)) {
        Ok(r) => Json(r).into_response(),
        Err(e) => refuse(StatusCode::NOT_FOUND, "no_receipt", e.to_string()),
    }
}

#[derive(Deserialize)]
struct NewLine {
    /// "entry" (the default) or "stamped".
    kind: Option<String>,
    /// 32 bytes, hex.
    tag: String,
    /// 32 bytes, hex.
    hash: String,
}

/// Whether `given` is the secret, in a time that says nothing about how much
/// of it was right. No secret set: nothing is.
#[must_use]
pub fn same_secret(given: &str, secret: &str) -> bool {
    use sha2::{Digest, Sha256};
    !secret.is_empty() && Sha256::digest(given.as_bytes()) == Sha256::digest(secret.as_bytes())
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}

async fn add_line(State(app): State<App>, headers: HeaderMap, Json(b): Json<NewLine>) -> Response {
    let given = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    if !given.is_some_and(|g| same_secret(g, &app.admin_token)) {
        return refuse(StatusCode::UNAUTHORIZED, "unauthorized", "placing a line as given needs the admin token");
    }
    let (Some(tag), Some(hash)) = (hex32(&b.tag), hex32(&b.hash)) else {
        return refuse(StatusCode::BAD_REQUEST, "bad_request", "tag and hash are 32 bytes each, in hex");
    };
    // A stamped line comes from a gate, signed, or not at all.
    if !matches!(b.kind.as_deref(), None | Some("entry")) {
        return refuse(StatusCode::BAD_REQUEST, "bad_request", "kind is \"entry\"");
    }
    match app.sequencer.submit(Submission { kind: Kind::Entry, time_ms: None, tag, hash, check: None }).await {
        Ok(p) => Json(json!({ "index": p.index, "line": BASE64_STANDARD.encode(p.line.to_bytes()), "time_ms": p.line.time_ms, "receipt": p.receipt })).into_response(),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

#[derive(Deserialize)]
struct Range {
    from: u64,
    to: u64,
}

async fn lines(State(app): State<App>, axum::extract::Query(r): axum::extract::Query<Range>) -> Response {
    let to = r.to.min(r.from.saturating_add(4096));
    match app.sequencer.read(|l| l.size().and_then(|size| l.lines(r.from, to.min(size)))) {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response(),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

#[derive(Deserialize)]
struct StampedLine {
    tag: String,
    hash: String,
    time_ms: u64,
    /// The gate's on the line, base64.
    signature: Option<String>,
}

/// The most stamped lines handed in at once.
const STAMPED_MAX: usize = 1000;

#[derive(Deserialize)]
#[serde(untagged)]
enum Stamped {
    Many {
        lines: Vec<StampedLine>,
        /// With these the log has every line the gate stamped up to here.
        until_ms: Option<u64>,
    },
    One(StampedLine),
}

async fn add_stamped(State(app): State<App>, headers: HeaderMap, Json(b): Json<Stamped>) -> Response {
    let given = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    if !given.is_some_and(|g| same_secret(g, &app.gate_token)) {
        return refuse(StatusCode::UNAUTHORIZED, "unauthorized", "handing in a stamped line needs the gate's token");
    }
    let (one, lines, until_ms) = match b {
        Stamped::One(line) => (true, vec![line], None),
        Stamped::Many { lines, until_ms } => (false, lines, until_ms),
    };
    if lines.len() > STAMPED_MAX {
        return refuse(StatusCode::BAD_REQUEST, "bad_request", format!("at most {STAMPED_MAX} lines at once"));
    }
    let mut submissions = Vec::with_capacity(lines.len());
    for l in &lines {
        let (Some(tag), Some(hash)) = (hex32(&l.tag), hex32(&l.hash)) else {
            return refuse(StatusCode::BAD_REQUEST, "bad_request", "tag and hash are 32 bytes each, in hex");
        };
        // The token alone does not make a stamp: a line no gate stamped would
        // also keep the gate from ever signing again.
        let line = Line { kind: Kind::Stamped, time_ms: l.time_ms, tag, hash };
        // Lines that wait at the gate come again and again: look first.
        let known = || app.sequencer.read(|log| log.find_line(&line)).is_ok_and(|at| at.is_some());
        let signature = l.signature.as_deref().and_then(|s| BASE64_STANDARD.decode(s).ok()).unwrap_or_default();
        if !app.countersigners.is_empty() && !known() && !app.countersigners.iter().any(|c| record_core::stamp::verify(c, &line, &signature)) {
            return refuse(StatusCode::FORBIDDEN, "unsigned", "a stamped line carries the signature of the gate that stamped it");
        }
        submissions.push(Submission { kind: Kind::Stamped, time_ms: Some(l.time_ms), tag, hash, check: None });
    }
    // All at once, so that they share a state.
    let mut tasks = tokio::task::JoinSet::new();
    for s in submissions {
        let sequencer = app.sequencer.clone();
        tasks.spawn(async move { sequencer.submit(s).await });
    }
    let done = tasks.join_all().await;
    if !one {
        let placed = done.iter().filter(|d| d.is_ok()).count();
        if let Some(until) = until_ms.filter(|_| placed == done.len()) {
            app.sequencer.note_stamps_until(until);
        }
        return Json(json!({ "placed": placed, "not_placed": done.len() - placed })).into_response();
    }
    match done.into_iter().next().unwrap_or_else(|| Err(Rejected::Failed("nothing was handed in".into()))) {
        Ok(p) => Json(json!({ "index": p.index, "time_ms": p.line.time_ms })).into_response(),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}
