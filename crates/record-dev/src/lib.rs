//! FOR TESTS ONLY. The record and the relay on localhost, with an issuer it makes up at
//! start and trusts by key, and a route that hands out a presentation for
//! any identity asked for. Clients in other languages test against the real
//! rules and the real signature checks this way.
//!
//! It refuses to listen anywhere but the loopback address, keeps its data in
//! a temporary directory, and is built into no image.
//!
//! ```text
//! record-dev [port]        # prints {"url", "audience", "log": <verifier key>, "issuer", "issuer_key", "relay": {"url", "audience"}} when ready
//! POST /dev/presentation   {"identity": "a@x.test", "person": "p@x.test", "scopes": ["record:write"],
//!                           "audience": <the record's, unless given>, "secs": <how long it is good for, 300 unless given>}
//!                          -> {"presentation": ..., "access_seed": <base64url>}
//! POST /dev/stamped        {"tag", "hash", "time_ms"}: a line as a gate would hand it in
//! POST /dev/advance        {"ms"}: moves the record's clock forward, so a deadline passes at once
//! POST /dev/outage         {"ms"}: as advance, and nothing was countersigned meanwhile: the log has a pause
//! POST /dev/refuse         {"on"}: while on, the record takes no entries, so a dispute has to be stamped
//! POST /v1/stamp           {"tag", "hash"}: as the gate's, for this record
//! POST /v1/find            {"nonce", "tags"}: as the gate's, with no signature
//! ```

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use base64::prelude::*;
use browserid_core::device::{AccessCert, Binding, DeviceCert, Holder, HolderMatcher, Purpose, ScopeEntry, Warrant};
use browserid_core::{Assertion, KeyPair, StatusRef};
use dulybound_relay::{Limits, Relay};
use record_core::keys::key;
use record_log::deals::Deals;
use record_log::http::{router, App};
use record_log::log::Log;
use record_log::sequencer::{Options, Sequencer, Submission};
use record_log::signed::{Settings, Verify};
use record_log::store::Store;
use serde::Deserialize;
use serde_json::{json, Value};

const ISSUER: &str = "idp.test";
/// A domain that is its own issuer: its identities are certified by a key of
/// its own.
pub const OWN: &str = "own.test";

/// With this set, `start` also runs a real gate, whose signature every state
/// needs, as in production. Its grace is a second.
pub static GATED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

struct Dev {
    audience: String,
    issuer: KeyPair,
    own: KeyPair,
    /// One device key for each person, so a person's grants agree.
    people: Mutex<HashMap<String, KeyPair>>,
    sequencer: Sequencer,
    refusing: std::sync::atomic::AtomicBool,
}

#[derive(Deserialize)]
struct Ask {
    identity: String,
    person: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    audience: Option<String>,
    secs: Option<i64>,
}

async fn presentation(State(dev): State<Arc<Dev>>, Json(ask): Json<Ask>) -> Json<Value> {
    let hour = chrono::Duration::hours(1);
    let person = ask.person.unwrap_or_else(|| ask.identity.clone());
    let owner = dev.people.lock().expect("lock").entry(person.clone()).or_insert_with(KeyPair::generate).clone();
    let access = KeyPair::generate();
    let speaks = |who: &str| if who.ends_with("@own.test") { (OWN, &dev.own) } else { (ISSUER, &dev.issuer) };
    let ((for_actor, actor_key), (for_person, person_key)) = (speaks(&ask.identity), speaks(&person));
    let audience = ask.audience.unwrap_or_else(|| dev.audience.clone());
    let warrant = Warrant::create_v2(
        &person,
        &ask.identity,
        Binding::Holder { matcher: HolderMatcher::new("ag.k1").expect("a holder") },
        &audience,
        ask.scopes.into_iter().map(ScopeEntry::Bare).collect(),
        hour,
        &owner,
        StatusRef { uri: "https://idp.test/status".into(), idx: 1 },
    )
    .expect("a warrant");
    let config = DeviceCert::create(for_person, &owner.public_key(), Purpose::Authorization, Holder::new("br.main").expect("a holder"), vec![person], hour, person_key, None).expect("a device cert");
    let presentation = format!(
        "{}~{}~{}~{}",
        AccessCert::create(for_actor, &ask.identity, Holder::new("ag.k1").expect("a holder"), &access.public_key(), hour, actor_key, None).expect("an access cert").encoded(),
        Assertion::create(&audience, chrono::Duration::seconds(ask.secs.unwrap_or(300)), &access).expect("an assertion").encoded(),
        warrant.encoded(),
        config.encoded(),
    );
    Json(json!({ "presentation": presentation, "access_seed": BASE64_URL_SAFE_NO_PAD.encode(access.secret_bytes()) }))
}

#[derive(Deserialize)]
struct Stamped {
    tag: String,
    hash: String,
    time_ms: u64,
}

async fn stamped(State(dev): State<Arc<Dev>>, Json(s): Json<Stamped>) -> Json<Value> {
    let hex32 = |s: &str| -> Option<[u8; 32]> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect::<Option<Vec<u8>>>()?.try_into().ok() };
    let (Some(tag), Some(hash)) = (hex32(&s.tag), hex32(&s.hash)) else { return Json(json!({ "error": "bad_request" })) };
    match dev.sequencer.submit(Submission { kind: record_core::Kind::Stamped, time_ms: Some(s.time_ms), tag, hash, check: None }).await {
        Ok(p) => Json(json!({ "index": p.index })),
        Err(e) => Json(json!({ "error": e.to_string() })),
    }
}

/// What the gate answers when asked to stamp a line, with the line handed in.
async fn stamp(State(dev): State<Arc<Dev>>, Json(mut s): Json<Value>) -> Json<Value> {
    s["time_ms"] = json!(record_log::clock::now_ms());
    let Ok(line) = serde_json::from_value::<Stamped>(s.clone()) else { return Json(json!({ "error": "bad_request" })) };
    match stamped(State(dev), Json(line)).await.0 {
        answer if answer.get("error").is_some() => Json(answer),
        _ => {
            let bytes = |k: &str| (0..32).map(|i| u8::from_str_radix(&s[k].as_str().unwrap_or_default()[2 * i..2 * i + 2], 16).unwrap_or_default()).collect::<Vec<u8>>().try_into().unwrap_or_default();
            let line = record_core::Line { kind: record_core::Kind::Stamped, time_ms: s["time_ms"].as_u64().unwrap_or_default(), tag: bytes("tag"), hash: bytes("hash") };
            Json(json!({ "time_ms": line.time_ms, "line": BASE64_STANDARD.encode(line.to_bytes()), "signed_in": s["presentation"].is_string() }))
        }
    }
}

#[derive(Deserialize)]
struct Find {
    nonce: String,
    tags: Vec<String>,
}

/// What a gate answers when asked for lines, out of the log itself.
async fn find(State(dev): State<Arc<Dev>>, Json(f): Json<Find>) -> Json<Value> {
    use record_core::find::{asked, Found, Line64};
    let hex32 = |s: &str| -> [u8; 32] { (0..32).map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2).unwrap_or_default(), 16).unwrap_or_default()).collect::<Vec<u8>>().try_into().unwrap_or_default() };
    let tags: Vec<[u8; 32]> = f.tags.iter().map(|t| hex32(t)).collect();
    let found: record_log::log::Result<Found> = dev.sequencer.read(|l| {
        let size = l.published()?.map_or(0, |s| s.size);
        let mut lines = Vec::new();
        for tag in &tags {
            let mut there = l.stamped(tag)?;
            there.extend(l.find_entry(tag)?.filter(|(i, _)| *i < size));
            for (i, line) in there {
                lines.push(Line64::new(Some(i), l.placed_ms(i)?.unwrap_or(line.time_ms), &line));
            }
        }
        Ok(Found { asked: asked(&hex32(&f.nonce), &tags), time_ms: record_log::clock::now_ms(), size, pauses: l.pauses()?.iter().filter(|p| p.0 < size).count() as u64, lines })
    });
    match found {
        Ok(found) => Json(json!({ "answer": serde_json::to_string(&found).unwrap_or_default(), "signature": "" })),
        Err(e) => Json(json!({ "error": "unavailable", "detail": e.to_string() })),
    }
}

#[derive(Deserialize)]
struct Refuse {
    on: bool,
}

async fn refuse(State(dev): State<Arc<Dev>>, Json(r): Json<Refuse>) -> Json<Value> {
    dev.refusing.store(r.on, std::sync::atomic::Ordering::SeqCst);
    Json(json!({ "on": r.on }))
}

async fn taking(State(dev): State<Arc<Dev>>, req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    use axum::response::IntoResponse;
    if dev.refusing.load(std::sync::atomic::Ordering::SeqCst) && req.method() == axum::http::Method::POST && req.uri().path() == "/v1/entries" {
        return (axum::http::StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "unavailable", "detail": "told to refuse" }))).into_response();
    }
    next.run(req).await
}

#[derive(Deserialize)]
struct Advance {
    ms: u64,
}

async fn outage(State(dev): State<Arc<Dev>>, Json(a): Json<Advance>) -> Json<Value> {
    let from = record_log::clock::now_ms();
    record_log::clock::advance(a.ms);
    let pause = dev.sequencer.with(|l| l.pause(from, record_log::clock::now_ms(), 0));
    dev.sequencer.beat_soon();
    for _ in 0..100 {
        if dev.sequencer.pauses().is_ok_and(|p| p.last().is_some_and(|p| p.1.start_ms >= from)) {
            return Json(json!({ "pause": pause.ok().flatten() }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Json(json!({ "error": "the pause was not published" }))
}

async fn advance(Json(a): Json<Advance>) -> Json<Value> {
    record_log::clock::advance(a.ms);
    Json(json!({ "time_ms": record_log::clock::now_ms() }))
}

/// A running record and relay. They stop when the process does; their data
/// goes when this is dropped.
pub struct Running {
    pub url: String,
    pub relay_url: String,
    /// The log's verifier key.
    pub log: String,
    pub issuer: &'static str,
    /// The made-up issuer's key, typed.
    pub issuer_key: String,
    /// The key of [`OWN`], typed.
    pub own_key: String,
    /// The real gate, and its database.
    pub gate_url: Option<String>,
    pub gate_db: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

/// Starts both on the loopback address; `port` 0 takes a free one.
///
/// # Errors
///
/// If a port or the temporary directory cannot be had.
pub async fn start(port: u16) -> anyhow::Result<Running> {
    // Loopback only: this hands a valid presentation to anyone who asks.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let url = format!("http://{}", listener.local_addr()?);
    let dir = tempfile::tempdir()?;
    let (issuer, own) = (KeyPair::generate(), KeyPair::generate());
    let log = Log::open(&dir.path().join("log.sqlite"), &dir.path().join("public"), key("record.test/dev", &[7; 32]).map_err(|e| anyhow::anyhow!("{e}"))?)?;
    let log_vkey = log.verifier_key().to_owned();
    let gate_db = dir.path().join("gate").join("gate.sqlite");
    let (mut witnesses, mut gate_url) = (Vec::new(), None);
    if GATED.load(std::sync::atomic::Ordering::SeqCst) {
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let at = format!("http://{}", l.local_addr()?);
        let set = record_gate::Settings { name: "gate.test/g".into(), seed: [11; 32], log_origin: "record.test/dev".into(), log_vkey: log_vkey.clone(), log_url: url.clone(), log_token: "gate-token".into(), grace: Duration::from_secs(1), pause_over: Duration::from_millis(record_core::line::PAUSE_OVER_MS), limits: record_gate::limits::Limits::default(), sign_in: None, lost_stamps_below: 0 };
        let gate = Arc::new(record_gate::Gate::open(&dir.path().join("gate"), set)?);
        witnesses.push(record_log::witness::Witness::new(&at, gate.verifier_key()).map_err(|e| anyhow::anyhow!("{e:?}"))?);
        let handing = gate.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                handing.hand_over().await;
            }
        });
        tokio::spawn(async move { axum::serve(l, record_gate::router(gate)).await });
        gate_url = Some(at);
    }
    let sequencer = Sequencer::start(log, Options { gather: Duration::from_millis(5), witnesses, ..Options::default() });
    let settings = |audience: &str| Settings { audience: audience.to_owned(), accepted_fallbacks: vec![ISSUER.into()], trust_issuers: vec![(ISSUER.into(), issuer.public_key().to_typed()), (OWN.into(), own.public_key().to_typed())], dev: true };
    let verify = Verify::new(&settings(&url))?;
    let relay_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let relay_url = format!("http://{}", relay_listener.local_addr()?);
    let relay = Relay::open(&dir.path().join("relay.sqlite"), dulybound_identity::live::Verify::new(&settings(&relay_url))?, Limits { sent_per_hour: 100_000, person_per_hour: 100_000, ..Limits::default() })?;
    tokio::spawn(async move { axum::serve(relay_listener, dulybound_relay::router(Arc::new(relay))).await });
    let issuer_key = issuer.public_key().to_typed();
    let own_key = own.public_key().to_typed();
    let deals = Deals::new(sequencer.clone(), Store::open(&dir.path().join("store.sqlite"))?, verify);
    let deals = Arc::new(if gate_url.is_some() { deals.with_gate() } else { deals });
    let app = App { sequencer: sequencer.clone(), countersigners: Vec::new(), admin_token: String::new(), gate_token: if gate_url.is_some() { "gate-token".into() } else { String::new() } };
    let dev = Arc::new(Dev { audience: url.clone(), issuer, own, people: Mutex::default(), sequencer, refusing: false.into() });
    let routes = router(app, Some(deals), dir.path().join("public")).merge(Router::new().route("/dev/presentation", post(presentation)).route("/dev/stamped", post(stamped)).route("/dev/advance", post(advance)).route("/dev/outage", post(outage)).route("/dev/refuse", post(refuse)).route("/v1/stamp", post(stamp)).route("/v1/find", post(find)).with_state(dev.clone())).layer(axum::middleware::from_fn_with_state(dev, taking));
    tokio::spawn(async move { axum::serve(listener, routes).await });
    Ok(Running { url, relay_url, log: log_vkey, issuer: ISSUER, issuer_key, own_key, gate_url, gate_db, _dir: dir })
}
