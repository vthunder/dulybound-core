//! A log with a gate as its countersigner: the gate keeps a copy, signs what
//! it has checked, and stops signing when the log leaves out a stamped line.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::response::IntoResponse;
use base64::prelude::*;
use browserid_core::device::{AccessCert, Binding, DeviceCert, Holder, HolderMatcher, Purpose, ScopeEntry, Warrant};
use browserid_core::{Assertion, KeyPair, StatusRef};
use record_core::keys::key;
use record_core::{Kind, Receipt, Trust};
use record_gate::limits::{Asker, Limits, Rate};
use record_gate::{Gate, Settings};
use record_log::http::{router, App};
use record_log::log::Log;
use record_log::sequencer::{Options, Sequencer};
use record_log::signed::Verify;
use record_log::witness::Witness;
use serde_json::{json, Value};

const GATE_SEED: [u8; 32] = [11; 32];

struct World {
    log_url: String,
    gate_url: String,
    http: reqwest::Client,
    trust: Trust,
    sequencer: Sequencer,
    issuer: KeyPair,
    dir: tempfile::TempDir,
}

const AUDIENCE: &str = "https://record.test";
const ISSUER: &str = "idp.test";

fn settings(log_vkey: &str, log_url: &str) -> Settings {
    Settings { name: "gate.test/g".into(), seed: GATE_SEED, log_origin: "record.test/log".into(), log_vkey: log_vkey.into(), log_url: log_url.into(), log_token: "gate-token".into(), grace: Duration::from_secs(60), pause_over: Duration::from_secs(300), limits: Limits::default(), sign_in: None, lost_stamps_below: 0 }
}

/// A log whose only countersigner is a gate. `gate_token` is what the log
/// accepts; the gate is given `token`.
async fn start(token: &str, grace: Duration) -> World {
    let few = Limits { open: Rate(3, 100), address: Rate(3, 100), ..Limits::default() };
    start_with(|s| Settings { log_token: token.into(), grace, limits: few, ..s }).await
}

async fn start_with(change: impl FnOnce(Settings) -> Settings) -> World {
    let o = Options::default();
    start_beating(change, o.beat, o.pause_over, Arc::default()).await
}

/// While `away`, the gate answers nobody.
async fn start_beating(change: impl FnOnce(Settings) -> Settings, beat: Duration, pause_over: Duration, away: Arc<AtomicBool>) -> World {
    let issuer = KeyPair::generate();
    let dir = tempfile::tempdir().unwrap();
    let log_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gate_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (log_url, gate_url) = (format!("http://{}", log_listener.local_addr().unwrap()), format!("http://{}", gate_listener.local_addr().unwrap()));
    let gate_vkey = key("gate.test/g", &GATE_SEED).unwrap().verifier_key;

    let log = Log::open(&dir.path().join("log.sqlite"), &dir.path().join("public"), key("record.test/log", &[9; 32]).unwrap()).unwrap();
    let log_vkey = log.verifier_key().to_owned();
    let trust = Trust::new(&log_vkey, &[&gate_vkey]).unwrap();
    let sequencer = Sequencer::start(log, Options { gather: Duration::from_millis(10), witnesses: vec![Witness::new(&gate_url, &gate_vkey).unwrap()], beat, pause_over, gate_token: "gate-token".into(), ..Options::default() });
    let app = App { sequencer: sequencer.clone(), countersigners: vec![gate_vkey], admin_token: "admin".into(), gate_token: "gate-token".into() };
    let public = dir.path().join("public");
    tokio::spawn(async move { axum::serve(log_listener, router(app, None, public)).await.unwrap() });

    let sign_in = Verify::new(&record_log::signed::Settings { audience: AUDIENCE.into(), accepted_fallbacks: vec![ISSUER.into()], trust_issuers: vec![(ISSUER.into(), issuer.public_key().to_typed())], dev: true }).unwrap();
    let gate = Arc::new(Gate::open(&dir.path().join("gate"), change(Settings { sign_in: Some(sign_in), pause_over, ..settings(&log_vkey, &log_url) })).unwrap());
    let handing = gate.clone();
    tokio::spawn(async move { handing.keep_handing_over().await });
    let routes = record_gate::router(gate).layer(axum::middleware::from_fn(move |req, next: axum::middleware::Next| {
        let away = away.load(Ordering::SeqCst);
        async move { if away { axum::http::StatusCode::BAD_GATEWAY.into_response() } else { next.run(req).await } }
    }));
    tokio::spawn(async move { axum::serve(gate_listener, routes).await.unwrap() });
    World { log_url, gate_url, http: reqwest::Client::new(), trust, sequencer, issuer, dir }
}

impl World {
    async fn line(&self, n: u8) -> Value {
        self.http.post(format!("{}/v1/lines", self.log_url)).bearer_auth("admin").json(&json!({ "tag": hex::encode([n; 32]), "hash": hex::encode([0xaa; 32]) })).send().await.unwrap().json().await.unwrap()
    }

    async fn stamp(&self, n: u8) -> (u16, Value) {
        let r = self.http.post(format!("{}/v1/stamp", self.gate_url)).json(&json!({ "tag": hex::encode([n; 32]), "hash": hex::encode([0xbb; 32]) })).send().await.unwrap();
        (r.status().as_u16(), r.json().await.unwrap())
    }
}

#[tokio::test]
async fn the_gate_signs_states_it_has_checked_and_gets_its_stamped_lines_into_the_log() {
    let w = start("gate-token", Duration::from_secs(60)).await;
    // Every state needs the gate's signature, and has it.
    for n in 1..=3u8 {
        let placed = w.line(n).await;
        let receipt: Receipt = serde_json::from_value(placed["receipt"].clone()).unwrap_or_else(|e| panic!("line {n}: {e}: {placed}"));
        let checked = w.trust.verify(&receipt).unwrap();
        assert!(checked.signed_at.iter().any(|(who, _)| who == "gate.test/g"), "{:?}", checked.signed_at);
    }

    // A stamped line carries the gate's time and reaches the log by itself.
    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let (status, stamped) = w.stamp(200).await;
    assert_eq!(status, 200, "{stamped}");
    let time_ms = stamped["time_ms"].as_u64().unwrap();
    assert!(time_ms >= before);
    // Asking again for the same tag gives the same line: one stamp, one time.
    assert_eq!(w.stamp(200).await.1["line"], stamped["line"]);

    let mut found = None;
    for _ in 0..50 {
        let r = w.http.get(format!("{}/v1/receipt/3", w.log_url)).send().await.unwrap();
        if r.status().is_success() {
            found = Some(r.json::<Receipt>().await.unwrap());
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let found = found.expect("the stamped line never reached the log");
    // For the JavaScript verifier's tests (js/test/fixtures/receipt.json).
    if let Ok(path) = std::env::var("RECORD_WRITE_FIXTURE") {
        let keys = w.http.get(format!("{}/v1/keys", w.log_url)).send().await.unwrap().json::<Value>().await.unwrap();
        std::fs::write(path, serde_json::to_string_pretty(&json!({ "keys": keys, "receipt": found })).unwrap()).unwrap();
    }
    let checked = w.trust.verify(&found).unwrap();
    assert_eq!((checked.line.kind, checked.line.time_ms, checked.line.tag), (Kind::Stamped, time_ms, [200; 32]));

    // The log carries on after it.
    assert!(w.line(4).await["receipt"].is_object());
    // The gate takes only so many stamps a minute.
    assert_eq!(w.stamp(201).await.0, 200);
    assert_eq!(w.stamp(202).await.0, 200);
    assert_eq!(w.stamp(203).await.0, 429);
}

#[tokio::test]
async fn a_log_that_leaves_out_a_stamped_line_gets_no_more_signatures() {
    // The log will not take this gate's stamped lines (the token is wrong),
    // which is what a log refusing a dispute looks like from outside.
    let w = start("wrong-token", Duration::from_millis(300)).await;
    assert!(w.line(1).await["receipt"].is_object());
    assert_eq!(w.stamp(200).await.0, 200);

    // Within the grace the gate still signs.
    assert!(w.line(2).await["receipt"].is_object());
    tokio::time::sleep(Duration::from_millis(400)).await;
    // After it, the log places lines but can publish nothing: no receipt,
    // and the state everyone sees stays where it was.
    let stuck = w.line(3).await;
    assert_eq!((stuck["index"].as_u64(), stuck["receipt"].is_null()), (Some(2), true), "{stuck}");
    let checkpoint = w.http.get(format!("{}/checkpoint", w.log_url)).send().await.unwrap().text().await.unwrap();
    assert_eq!(checkpoint.lines().nth(1), Some("2"));

    // The log gives in and includes the line: the gate signs again, and the
    // lines that waited get their receipts.
    let line = w.stamp(200).await.1;
    let r = w.http.post(format!("{}/v1/stamped", w.log_url)).bearer_auth("gate-token").json(&json!({ "tag": hex::encode([200u8; 32]), "hash": hex::encode([0xbb; 32]), "time_ms": line["time_ms"], "signature": line["signature"] })).send().await.unwrap();
    assert!(r.status().is_success());
    let receipt: Receipt = w.http.get(format!("{}/v1/receipt/2", w.log_url)).send().await.unwrap().json().await.unwrap();
    assert!(w.trust.verify(&receipt).is_ok());
    assert!(w.line(5).await["receipt"].is_object());
}

/// AUDIT-2026-12: anyone can have any tag stamped, also one the log holds or
/// is about to. Such a stamp is a line of its own, and stops nothing.
#[tokio::test]
async fn a_stamp_on_a_tag_the_log_holds_is_one_more_line() {
    let w = start("gate-token", Duration::from_millis(300)).await;
    assert!(w.line(1).await["receipt"].is_object());
    assert_eq!(w.stamp(1).await.0, 200); // in the log already
    assert_eq!(w.stamp(2).await.0, 200); // the next entry's
    assert!(w.line(2).await["index"].is_u64());
    // Past the grace the gate still signs: it has seen both its lines.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let last = w.line(3).await;
    assert!(last["receipt"].is_object(), "the gate stopped signing: {last}");
    // Two stamps, three entries: each stamped line went in once.
    assert_eq!(last["index"], 4);
}

impl World {
    /// Changes a database of the gate's from beside it.
    fn beside(&self, sql: &str) {
        let db = rusqlite::Connection::open(self.dir.path().join("gate/gate.sqlite")).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        db.execute_batch(sql).unwrap();
    }

    fn copy(&self) -> Log {
        Log::open(&self.dir.path().join("gate/copy.sqlite"), &self.dir.path().join("gate/copy"), key("gate.test/g", &GATE_SEED).unwrap()).unwrap()
    }

    /// Whether every line so far gets its receipt within some seconds.
    async fn has_receipt(&self, index: u64) -> bool {
        for _ in 0..80 {
            if self.http.get(format!("{}/v1/receipt/{index}", self.log_url)).send().await.unwrap().status().is_success() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    async fn healthz(&self) -> u16 {
        self.http.get(format!("{}/healthz", self.gate_url)).send().await.unwrap().status().as_u16()
    }
}

/// AUDIT-2026-12: a write of the gate's that fails, as on a full disk, costs
/// that signature and no other.
#[tokio::test(flavor = "multi_thread")]
async fn one_failed_write_does_not_stop_the_gate() {
    let w = start("gate-token", Duration::from_secs(60)).await;
    assert!(w.line(1).await["receipt"].is_object());
    w.beside("CREATE TRIGGER full BEFORE UPDATE ON signed BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END;");
    let refused = w.line(2).await;
    assert_eq!((refused["index"].as_u64(), refused["receipt"].is_null()), (Some(1), true), "{refused}");
    assert_eq!(w.healthz().await, 200);
    w.beside("DROP TRIGGER full;");
    assert!(w.has_receipt(1).await);
    assert!(w.line(3).await["receipt"].is_object());
}

/// AUDIT-2026-12: what the gate signed counts, and its copy follows: lines it
/// lost it takes again, lines it did not sign for it drops.
#[tokio::test]
async fn a_copy_too_short_or_too_long_is_put_right() {
    let w = start("gate-token", Duration::from_secs(60)).await;
    for n in 1..=5 {
        assert!(w.line(n).await["receipt"].is_object());
    }
    for keep in [4, 0] {
        w.copy().truncate(keep).unwrap();
        assert!(w.line(10 + keep as u8).await["receipt"].is_object(), "{keep} lines kept");
    }
    let stray = record_core::Line { kind: Kind::Entry, time_ms: 1, tag: [99; 32], hash: [99; 32] };
    w.copy().append(&[stray]).unwrap();
    assert!(w.line(20).await["receipt"].is_object());
    // The right length, and other lines: the log's lines do not fit onto it.
    let size = w.copy().size().unwrap();
    w.copy().truncate(size - 1).unwrap();
    w.copy().truncate(2).unwrap();
    w.copy().append(&[stray]).unwrap();
    w.line(21).await;
    assert!(w.has_receipt(size).await, "a wrong copy is taken again");
}

/// AUDIT-2026-12: stamps that wait while the log is away go in together.
#[tokio::test]
async fn many_waiting_stamps_go_in_at_once() {
    let w = start("gate-token", Duration::from_millis(300)).await;
    assert!(w.line(1).await["receipt"].is_object());
    // As the gate leaves them: signed when they were stamped.
    let gate = key("gate.test/g", &GATE_SEED).unwrap();
    let signed = |n: u32| {
        let both: [u8; 32] = hex::decode(format!("{n:064x}")).unwrap().try_into().unwrap();
        hex::encode(gate.stamp(&record_core::Line { kind: Kind::Stamped, time_ms: 1000, tag: both, hash: both }))
    };
    let many: String = (0..1200u32).map(|n| format!("INSERT INTO stamps (tag, hash, time_ms, signature) VALUES (x'{n:064x}', x'{n:064x}', 1000, x'{}');", signed(n))).collect();
    w.beside(&format!("BEGIN; {many} COMMIT;"));
    let started = std::time::Instant::now();
    assert_eq!(w.stamp(200).await.0, 200); // has the gate hand them over
    assert!(w.has_receipt(1201).await);
    assert!(started.elapsed() < Duration::from_secs(8), "{:?}", started.elapsed());
    assert!(w.line(2).await["receipt"].is_object());
}

/// AUDIT-2026-12: the log knows up to when it has all the gate stamped, also
/// when that is nothing, and does not take it for so while a line is missing.
#[tokio::test]
async fn the_gate_says_up_to_when_the_log_has_all_its_stamps() {
    let heard = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let log_url = format!("http://{}", listener.local_addr().unwrap());
    let says = heard.clone();
    let log = axum::Router::new().route("/v1/stamped", axum::routing::post(move |axum::Json(v): axum::Json<Value>| {
        // Takes all but the first lot.
        let first = says.lock().unwrap().len() == 1;
        let n = v["lines"].as_array().unwrap().len();
        says.lock().unwrap().push(v);
        async move { axum::Json(json!({ "placed": n - usize::from(first), "not_placed": usize::from(first) })) }
    }));
    tokio::spawn(async move { axum::serve(listener, log).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let log_vkey = key("record.test/log", &[9; 32]).unwrap().verifier_key;
    let gate = Gate::open(dir.path(), Settings { limits: Limits { open: Rate(1000, 1000), address: Rate(1000, 1000), ..Limits::default() }, ..settings(&log_vkey, &log_url) }).unwrap();

    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    gate.hand_over().await;
    for n in 0..600u32 {
        let mut tag = [0; 32];
        tag[..4].copy_from_slice(&n.to_be_bytes());
        gate.stamp(tag, [1; 32], &Asker::Address("a".into())).unwrap().unwrap();
    }
    gate.hand_over().await;
    gate.hand_over().await;
    let heard = heard.lock().unwrap();
    let seen: Vec<(usize, bool)> = heard.iter().map(|v| (v["lines"].as_array().unwrap().len(), v["until_ms"].is_u64())).collect();
    assert_eq!(seen, [(0, true), (500, false), (100, false), (500, false), (100, true)]);
    assert!(heard[0]["until_ms"].as_u64().unwrap() + 1 >= before);
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

/// What `person`'s agent signs in with for a stamp on these two.
fn sign_in(issuer: &KeyPair, person: &str, scope: &str, tag: u8, hash: u8) -> Value {
    let (access, owner, hour) = (KeyPair::generate(), KeyPair::generate(), chrono::Duration::hours(1));
    let binding = Binding::Holder { matcher: HolderMatcher::new("ag.k1").unwrap() };
    let warrant = Warrant::create_v2(person, "agent@a.test", binding, AUDIENCE, vec![ScopeEntry::Bare(scope.into())], hour, &owner, StatusRef { uri: "https://idp.test/status".into(), idx: 1 }).unwrap();
    let config = DeviceCert::create(ISSUER, &owner.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(), vec![person.into()], hour, issuer, None).unwrap();
    let cert = AccessCert::create(ISSUER, "agent@a.test", Holder::new("ag.k1").unwrap(), &access.public_key(), hour, issuer, None).unwrap();
    let assertion = Assertion::create(AUDIENCE, chrono::Duration::minutes(5), &access).unwrap();
    json!({ "presentation": format!("{}~{}~{}~{}", cert.encoded(), assertion.encoded(), warrant.encoded(), config.encoded()), "signature": BASE64_URL_SAFE_NO_PAD.encode(access.sign(&record_core::stamp::ask(&[tag; 32], &[hash; 32]))) })
}

impl World {
    async fn ask(&self, tag: u8, hash: u8, from: &str, signed: Option<Value>) -> (u16, Value) {
        let mut body = signed.unwrap_or_else(|| json!({}));
        (body["tag"], body["hash"]) = (json!(hex::encode([tag; 32])), json!(hex::encode([hash; 32])));
        let r = self.http.post(format!("{}/v1/stamp", self.gate_url)).header("x-forwarded-for", from).json(&body).send().await.unwrap();
        (r.status().as_u16(), r.json().await.unwrap())
    }

    /// The log's word on lines somebody put into its database.
    fn slip_in(&self, lines: &[record_core::Line]) {
        self.sequencer.with(|l| l.append(lines)).unwrap();
    }
}

/// AUDIT-2026-12: whoever has the deal's key can have a dispute's tag
/// stamped. It takes nobody's place: the other gets a stamp of their own, and
/// each has the gate's signature on the line that was asked for.
#[tokio::test]
async fn a_stamp_on_the_same_tag_takes_nobodys_place() {
    let w = start("gate-token", Duration::from_secs(60)).await;
    let (_, his) = w.ask(7, 0, "1.1.1.1", None).await;
    let (_, hers) = w.ask(7, 9, "2.2.2.2", None).await;
    for (answer, hash) in [(&his, 0), (&hers, 9)] {
        let line = record_core::Line::from_bytes(&BASE64_STANDARD.decode(answer["line"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!((line.kind, line.tag, line.hash), (Kind::Stamped, [7; 32], [hash; 32]));
        let signature = BASE64_STANDARD.decode(answer["signature"].as_str().unwrap()).unwrap();
        assert!(w.trust.stamped(&line, &signature));
        assert!(!w.trust.stamped(&record_core::Line { time_ms: line.time_ms - 1, ..line }, &signature));
    }
    // Asking again gives the same stamp.
    assert_eq!(w.ask(7, 9, "2.2.2.2", None).await.1["line"], hers["line"]);
    assert!(w.has_receipt(1).await);
    assert_eq!(w.sequencer.read(|l| l.stamped(&[7; 32])).unwrap().len(), 2);
}

/// AUDIT-2026-12: strangers use up what strangers have, and no more.
#[tokio::test]
async fn strangers_leave_room_for_who_signs_in() {
    let w = start("gate-token", Duration::from_secs(60)).await;
    let of = |scope, tag, hash| Some(sign_in(&w.issuer, "person@a.test", scope, tag, hash));
    for n in 0..5 {
        assert_eq!(w.ask(n, 1, &format!("1.1.1.{n}"), None).await.0, if n < 3 { 200 } else { 429 });
    }
    let (status, got) = w.ask(10, 1, "1.1.1.9", of("record:write", 10, 1)).await;
    assert_eq!((status, &got["signed_in"]), (200, &json!(true)), "{got}");
    // A sign-in is good for the stamp it was made for, and by who may write.
    for bad in [of("record:write", 10, 2), of("record:read", 11, 1), Some(json!({ "presentation": "x", "signature": "y" }))] {
        assert_eq!(w.ask(11, 1, "1.1.1.9", bad).await.0, 429);
    }
}

/// AUDIT-2026-12: neither the log nor whoever has the gate's token can make a
/// stamp: the log takes none unsigned, and the gate signs no state with one
/// it did not make.
#[tokio::test]
async fn a_stamp_the_gate_did_not_make_is_worth_nothing() {
    let foreign = record_core::Line { kind: Kind::Stamped, time_ms: now() - 24 * 3_600_000, tag: [7; 32], hash: [1; 32] };
    let w = start("gate-token", Duration::from_secs(60)).await;
    let by_token = json!({ "lines": [{ "tag": hex::encode(foreign.tag), "hash": hex::encode(foreign.hash), "time_ms": foreign.time_ms, "signature": "AAAA" }] });
    let r = w.http.post(format!("{}/v1/stamped", w.log_url)).bearer_auth("gate-token").json(&by_token).send().await.unwrap();
    assert_eq!((r.status().as_u16(), w.sequencer.read(|l| l.size()).unwrap()), (403, 0));
    assert!(w.line(1).await["receipt"].is_object());
    w.slip_in(&[foreign]);
    assert!(w.line(2).await["receipt"].is_null(), "the gate signed a stamp it never gave");

    // A gate that lost its stamps can be told so.
    let w = start_with(|s| Settings { lost_stamps_below: 1, ..s }).await;
    w.slip_in(&[foreign]);
    assert!(w.line(1).await["receipt"].is_object());
    w.slip_in(&[foreign]);
    assert!(w.line(2).await["receipt"].is_null());
}

/// AUDIT-2026-12: an entry is dated when it can have been placed.
#[tokio::test]
async fn an_entry_dated_far_off_gets_no_signature() {
    let (hour, month) = (3_600_000, 30 * 24 * 3_600_000);
    for off in [-month, -hour, hour, month] {
        let w = start("gate-token", Duration::from_secs(60)).await;
        assert!(w.line(1).await["receipt"].is_object());
        w.slip_in(&[record_core::Line { kind: Kind::Entry, time_ms: now().saturating_add_signed(off), tag: [8; 32], hash: [1; 32] }]);
        assert!(w.line(2).await["receipt"].is_null(), "{off} ms off");
    }
}

/// A gate from before 2026-12 keeps its stamps, and what it signed.
#[tokio::test]
async fn an_older_gates_database_is_brought_along() {
    let dir = tempfile::tempdir().unwrap();
    let old = rusqlite::Connection::open(dir.path().join("gate.sqlite")).unwrap();
    old.execute_batch(
        "CREATE TABLE signed (id INTEGER PRIMARY KEY CHECK (id = 1), size INTEGER NOT NULL, hash BLOB NOT NULL);
         CREATE TABLE stamps (tag BLOB PRIMARY KEY, hash BLOB NOT NULL, time_ms INTEGER NOT NULL, idx INTEGER);",
    )
    .unwrap();
    old.execute("INSERT INTO stamps VALUES (?1, ?2, 1234, 5)", rusqlite::params![[1u8; 32].as_slice(), [2u8; 32].as_slice()]).unwrap();
    drop(old);
    let log_vkey = key("record.test/log", &[9; 32]).unwrap().verifier_key;
    for _ in 0..2 {
        let gate = Gate::open(dir.path(), settings(&log_vkey, "http://127.0.0.1:1")).unwrap();
        let by = Asker::Address("a".into());
        assert_eq!(gate.stamp([1; 32], [2; 32], &by).unwrap().unwrap().time_ms, 1234);
        assert!(gate.stamp([1; 32], [3; 32], &by).unwrap().unwrap().time_ms > 1234);
    }
}

/// With nothing new the state is signed again and again; a while without
/// that is a pause in the log, once, from what the gate signed last.
#[tokio::test]
async fn an_outage_shows_in_the_log_as_a_pause() {
    let away = Arc::new(AtomicBool::new(false));
    let w = start_beating(|s| s, Duration::from_millis(500), Duration::from_secs(5), away.clone()).await;
    assert!(w.line(1).await["receipt"].is_object());
    let published = || w.sequencer.read(|l| l.published().unwrap().unwrap());
    let first = published();
    tokio::time::sleep(Duration::from_secs(6)).await;
    let beaten = published();
    assert!(beaten.size == first.size && beaten.time_ms > first.time_ms + 3000, "nothing new, and signed again");
    assert!(w.sequencer.pauses().unwrap().is_empty());

    away.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(7)).await;
    let last = published();
    away.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let pauses = w.sequencer.pauses().unwrap();
    let [(index, pause)] = pauses.as_slice() else { panic!("{pauses:?}") };
    assert!(pause.start_ms == last.time_ms / 1000 * 1000 && pause.end_ms > pause.start_ms + 5000, "{pause:?}, last published {}", last.time_ms);
    let receipt = w.sequencer.read(|l| l.receipt(*index)).unwrap();
    assert_eq!(w.trust.verify(&receipt).unwrap().line.pause(), Some(*pause));
    assert!(w.line(2).await["receipt"].is_object());
}

/// The log cannot call a pause what was none.
#[tokio::test]
async fn a_pause_the_gate_did_not_see_gets_no_signature() {
    use record_core::line::Pause;
    for (from, to) in [(-600_000, 0), (-3_600_000, -3_000_000), (0, 600_000), (-1000, 0)] {
        let w = start("gate-token", Duration::from_secs(60)).await;
        assert!(w.line(1).await["receipt"].is_object());
        let at = |off: i64| now().saturating_add_signed(off);
        w.slip_in(&[record_core::Line::of_pause(Pause { start_ms: at(from), end_ms: at(to) })]);
        assert!(w.line(2).await["receipt"].is_null(), "{from} to {to}");
    }
}

/// Once the log was told when the gate signed last, a state from before that
/// gets no signature: the log may have written a pause by the answer.
#[tokio::test]
async fn what_the_gate_told_the_log_stays_true() {
    let w = start("gate-token", Duration::from_secs(60)).await;
    assert!(w.line(1).await["receipt"].is_object());
    let ask = async |token: &str, before: u64| w.http.get(format!("{}/v1/last?before={before}", w.gate_url)).bearer_auth(token).send().await.unwrap();
    assert_eq!(ask("another", now() + 60_000).await.status(), 401);
    assert!(w.line(2).await["receipt"].is_object(), "a stranger's question binds nobody");
    assert!(ask("gate-token", now() + 60_000).await.json::<Value>().await.unwrap()["time_ms"].is_u64());
    assert!(w.line(3).await["receipt"].is_null());
}

/// A reader with a deal's key asks for the tags its lines would have.
#[tokio::test]
async fn the_gate_says_which_lines_carry_a_tag_and_signs_it() {
    let w = start("gate-token", Duration::from_secs(60)).await;
    let http = reqwest::Client::new();
    let ask = async |trust: &Trust, tags: &[[u8; 32]]| record_client::find(&http, &w.gate_url, trust, tags).await;
    let none = ask(&w.trust, &[[1; 32], [2; 32]]).await.unwrap();
    assert!(none.lines.is_empty() && none.pauses == 0);

    assert!(w.line(1).await["receipt"].is_object());
    let (_, stamped) = w.stamp(2).await;
    let found = ask(&w.trust, &[[1; 32], [2; 32], [3; 32]]).await.unwrap();
    assert_eq!(found.lines.len(), 2);
    assert_eq!((found.lines[0].0, found.lines[0].2.kind), (Some(0), Kind::Entry));
    // A stamp counts from when it was made, in the log or not yet.
    assert_eq!((found.lines[1].2.kind, json!(found.lines[1].2.time_ms)), (Kind::Stamped, stamped["time_ms"].clone()));
    for _ in 0..50 {
        if ask(&w.trust, &[[2; 32]]).await.unwrap().lines[0].0 == Some(1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let later = ask(&w.trust, &[[2; 32]]).await.unwrap();
    assert_eq!((later.lines.len(), later.lines[0].0), (1, Some(1)), "in the log now, and named once");

    // Another key's answer is not the gate's, and no answer is for another question.
    let keys = |gate: [u8; 32]| Trust::new(&key("record.test/log", &[9; 32]).unwrap().verifier_key, &[&key("gate.test/g", &gate).unwrap().verifier_key]).unwrap();
    assert!(matches!(ask(&keys([12; 32]), &[[1; 32]]).await, Err(record_client::Error::Unchecked(_))));
    let said: record_core::find::SignedAnswer = http.post(format!("{}/v1/find", w.gate_url)).json(&json!({ "nonce": hex::encode([5; 32]), "tags": [hex::encode([1; 32])] })).send().await.unwrap().json().await.unwrap();
    let asked = |nonce: u8, tag: u8| record_core::find::asked(&[nonce; 32], &[[tag; 32]]);
    assert!(w.trust.found(&said, &asked(5, 1)).is_some());
    assert!(w.trust.found(&said, &asked(6, 1)).is_none() && w.trust.found(&said, &asked(5, 2)).is_none());
    let changed = record_core::find::SignedAnswer { answer: said.answer.replace("\"pauses\":0", "\"pauses\":1"), ..said.clone() };
    assert!(w.trust.found(&changed, &asked(5, 1)).is_none());
    // Too many at once.
    let many: Vec<String> = (0..33).map(|n| hex::encode([n; 32])).collect();
    assert_eq!(http.post(format!("{}/v1/find", w.gate_url)).json(&json!({ "nonce": hex::encode([5; 32]), "tags": many })).send().await.unwrap().status(), 400);
}
