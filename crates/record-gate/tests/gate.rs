//! A log with a gate as its countersigner: the gate keeps a copy, signs what
//! it has checked, and stops signing when the log leaves out a stamped line.

use std::sync::Arc;
use std::time::Duration;

use record_core::keys::key;
use record_core::{Kind, Receipt, Trust};
use record_gate::{Gate, Settings};
use record_log::http::{router, App};
use record_log::log::Log;
use record_log::sequencer::{Options, Sequencer};
use record_log::witness::Witness;
use serde_json::{json, Value};

const GATE_SEED: [u8; 32] = [11; 32];

struct World {
    log_url: String,
    gate_url: String,
    http: reqwest::Client,
    trust: Trust,
    dir: tempfile::TempDir,
}

/// A log whose only countersigner is a gate. `gate_token` is what the log
/// accepts; the gate is given `token`.
async fn start(token: &str, grace: Duration) -> World {
    let dir = tempfile::tempdir().unwrap();
    let log_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gate_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (log_url, gate_url) = (format!("http://{}", log_listener.local_addr().unwrap()), format!("http://{}", gate_listener.local_addr().unwrap()));
    let gate_vkey = key("gate.test/g", &GATE_SEED).unwrap().verifier_key;

    let log = Log::open(&dir.path().join("log.sqlite"), &dir.path().join("public"), key("record.test/log", &[9; 32]).unwrap()).unwrap();
    let log_vkey = log.verifier_key().to_owned();
    let trust = Trust::new(&log_vkey, &[&gate_vkey]).unwrap();
    let sequencer = Sequencer::start(log, Options { gather: Duration::from_millis(10), witnesses: vec![Witness::new(&gate_url, &gate_vkey).unwrap()] });
    let app = App { sequencer, countersigners: vec![gate_vkey], admin_token: "admin".into(), gate_token: "gate-token".into() };
    let public = dir.path().join("public");
    tokio::spawn(async move { axum::serve(log_listener, router(app, None, public)).await.unwrap() });

    let gate = Arc::new(
        Gate::open(
            &dir.path().join("gate"),
            Settings { name: "gate.test/g".into(), seed: GATE_SEED, log_origin: "record.test/log".into(), log_vkey, log_url: log_url.clone(), log_token: token.into(), grace, stamps_per_minute: 3 },
        )
        .unwrap(),
    );
    tokio::spawn(async move { axum::serve(gate_listener, record_gate::router(gate)).await.unwrap() });
    World { log_url, gate_url, http: reqwest::Client::new(), trust, dir }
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
    let r = w.http.post(format!("{}/v1/stamped", w.log_url)).bearer_auth("gate-token").json(&json!({ "tag": hex::encode([200u8; 32]), "hash": hex::encode([0xbb; 32]), "time_ms": line["time_ms"] })).send().await.unwrap();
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
    let many: String = (0..1200u32).map(|n| format!("INSERT INTO stamps (tag, hash, time_ms) VALUES (x'{n:064x}', x'{n:064x}', 1000);")).collect();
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
    let gate = Gate::open(dir.path(), Settings { name: "gate.test/g".into(), seed: GATE_SEED, log_origin: "record.test/log".into(), log_vkey, log_url, log_token: "t".into(), grace: Duration::from_secs(60), stamps_per_minute: 1000 }).unwrap();

    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    gate.hand_over().await;
    for n in 0..600u32 {
        let mut tag = [0; 32];
        tag[..4].copy_from_slice(&n.to_be_bytes());
        gate.stamp(tag, [1; 32]).unwrap().unwrap();
    }
    gate.hand_over().await;
    gate.hand_over().await;
    let heard = heard.lock().unwrap();
    let seen: Vec<(usize, bool)> = heard.iter().map(|v| (v["lines"].as_array().unwrap().len(), v["until_ms"].is_u64())).collect();
    assert_eq!(seen, [(0, true), (500, false), (100, false), (500, false), (100, true)]);
    assert!(heard[0]["until_ms"].as_u64().unwrap() + 1 >= before);
}
