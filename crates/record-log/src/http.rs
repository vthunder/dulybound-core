//! The log over HTTP.
//!
//! Public, for anyone:
//! - `GET /checkpoint`, `GET /tile/...`: the log as C2SP tlog-tiles, served
//!   from the files the log writes.
//! - `GET /v1/keys`: the log's origin and verifier key, and its
//!   countersigners' keys.
//! - `GET /v1/receipt/{index}`: the receipt for a line.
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
use record_core::Kind;
use serde::Deserialize;
use serde_json::json;
use tower_http::services::ServeDir;

use crate::sequencer::{Sequencer, Submission};

#[derive(Clone)]
pub struct App {
    pub sequencer: Sequencer,
    /// The countersigners' verifier keys, as text.
    pub countersigners: Vec<String>,
    /// Empty: `POST /v1/lines` is off.
    pub admin_token: String,
}

fn refuse(status: StatusCode, error: &str, detail: impl Into<String>) -> Response {
    (status, Json(json!({ "error": error, "detail": detail.into() }))).into_response()
}

pub fn router(app: App, deals: Option<std::sync::Arc<crate::deals::Deals>>, public_dir: PathBuf) -> Router {
    let deals = deals.map_or_else(Router::new, crate::deals::router);
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/keys", get(keys))
        .route("/v1/receipt/{index}", get(receipt))
        .route("/v1/lines", post(add_line))
        .with_state(app)
        .merge(deals)
        .fallback_service(ServeDir::new(public_dir))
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
    /// Only for a stamped line.
    time_ms: Option<u64>,
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}

async fn add_line(State(app): State<App>, headers: HeaderMap, Json(b): Json<NewLine>) -> Response {
    let given = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    if app.admin_token.is_empty() || given != Some(app.admin_token.as_str()) {
        return refuse(StatusCode::UNAUTHORIZED, "unauthorized", "placing a line as given needs the admin token");
    }
    let (Some(tag), Some(hash)) = (hex32(&b.tag), hex32(&b.hash)) else {
        return refuse(StatusCode::BAD_REQUEST, "bad_request", "tag and hash are 32 bytes each, in hex");
    };
    let kind = match b.kind.as_deref() {
        None | Some("entry") => Kind::Entry,
        Some("stamped") if b.time_ms.is_some() => Kind::Stamped,
        _ => return refuse(StatusCode::BAD_REQUEST, "bad_request", "kind is \"entry\" or \"stamped\"; a stamped line carries time_ms"),
    };
    match app.sequencer.submit(Submission { kind, time_ms: b.time_ms, tag, hash, check: None }).await {
        Ok(p) => Json(json!({ "index": p.index, "line": BASE64_STANDARD.encode(p.line.to_bytes()), "time_ms": p.line.time_ms, "receipt": p.receipt })).into_response(),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}
