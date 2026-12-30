//! A log put back from a backup: it gives no place it has given before, and
//! gets the lines it lost back from the gate's copy.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use record_core::keys::key;
use record_core::{Receipt, Trust};
use record_gate::limits::Limits;
use record_gate::{Gate, Settings};
use record_log::http::{router, App};
use record_log::log::Log;
use record_log::sequencer::{Options, Sequencer, Standing};
use record_log::witness::Witness;
use serde_json::{json, Value};

const GATE_SEED: [u8; 32] = [11; 32];

struct Run {
    log_url: String,
    http: reqwest::Client,
    trust: Trust,
    sequencer: Sequencer,
}

fn open(dir: &Path) -> Log {
    std::fs::create_dir_all(dir).unwrap();
    Log::open(&dir.join("log.sqlite"), &dir.join("public"), key("record.test/log", &[9; 32]).unwrap()).unwrap()
}

/// The log and its gate over the data in the two folders, as a start of both
/// has it. The gate answers only after `gate_after`.
async fn run(log_dir: &Path, gate_dir: &Path, gate_after: Duration) -> Run {
    let log_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gate_at = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let (log_url, gate_url) = (format!("http://{}", log_listener.local_addr().unwrap()), format!("http://{gate_at}"));
    let gate_vkey = key("gate.test/g", &GATE_SEED).unwrap().verifier_key;
    let settings = |log_vkey: &str| Settings { name: "gate.test/g".into(), seed: GATE_SEED, log_origin: "record.test/log".into(), log_vkey: log_vkey.into(), log_url: log_url.clone(), log_token: "gate-token".into(), grace: Duration::from_secs(60), pause_over: Duration::from_secs(300), limits: Limits::default(), sign_in: None, lost_stamps_below: 0 };
    let log = open(log_dir);
    let log_vkey = log.verifier_key().to_owned();
    let trust = Trust::new(&log_vkey, &[&gate_vkey]).unwrap();
    let gate = Arc::new(Gate::open(gate_dir, settings(&log_vkey)).unwrap());
    tokio::spawn(async move {
        tokio::time::sleep(gate_after).await;
        axum::serve(tokio::net::TcpListener::bind(gate_at).await.unwrap(), record_gate::router(gate)).await.unwrap();
    });
    let sequencer = Sequencer::start(log, Options { gather: Duration::from_millis(10), witnesses: vec![Witness::new(&gate_url, &gate_vkey).unwrap()], gate_token: "gate-token".into(), known_within: Duration::from_secs(4), ..Options::default() });
    let app = App { sequencer: sequencer.clone(), countersigners: vec![gate_vkey], admin_token: "admin".into(), gate_token: "gate-token".into() };
    let public = log_dir.join("public");
    tokio::spawn(async move { axum::serve(log_listener, router(app, None, public)).await.unwrap() });
    Run { log_url, http: reqwest::Client::new(), trust, sequencer }
}

impl Run {
    async fn line(&self, n: u8) -> (u16, Value) {
        let r = self.http.post(format!("{}/v1/lines", self.log_url)).bearer_auth("admin").json(&json!({ "tag": hex::encode([n; 32]), "hash": hex::encode([n; 32]) })).send().await.unwrap();
        (r.status().as_u16(), r.json().await.unwrap())
    }
    /// Places line `n`, and gives its receipt.
    async fn placed(&self, n: u8) -> Receipt {
        let (status, v) = self.line(n).await;
        assert_eq!(status, 200, "line {n}: {v}");
        serde_json::from_value(v["receipt"].clone()).unwrap_or_else(|e| panic!("line {n}: {e}: {v}"))
    }
    async fn health(&self) -> u16 {
        self.http.get(format!("{}/healthz", self.log_url)).send().await.unwrap().status().as_u16()
    }
}

/// A copy of every database in `from`, as the nightly backup makes it.
fn backup(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for f in std::fs::read_dir(from).unwrap().map(|f| f.unwrap().path()).filter(|p| p.extension().is_some_and(|e| e == "sqlite")) {
        rusqlite::Connection::open(&f).unwrap().execute("VACUUM INTO ?1", [to.join(f.file_name().unwrap()).to_str().unwrap()]).unwrap();
    }
}

const NOW: Duration = Duration::ZERO;

#[tokio::test]
async fn a_log_put_back_takes_no_line_until_it_has_its_lines_back() {
    let t = tempfile::tempdir().unwrap();
    let dir = |n: &str| t.path().join(n);
    let day = run(&dir("log"), &dir("gate"), NOW).await;
    let first = day.placed(1).await;
    backup(&dir("log"), &dir("night"));
    let (lost, last) = (day.placed(2).await, day.placed(3).await);

    // The log alone goes back a day.
    let after = run(&dir("night"), &dir("gate"), NOW).await;
    for n in 4..=6u8 {
        let (status, said) = after.line(n).await;
        assert_eq!(status, 503, "line {n}: {said}");
        assert!(said["detail"].as_str().unwrap().contains("put back from a backup"), "{said}");
    }
    assert!(matches!(after.sequencer.standing(), Standing::Behind(_)));
    assert_eq!(after.health().await, 503);
    assert_eq!(after.sequencer.read(|l| l.size()).unwrap(), 1);

    // It takes the lines it lost from the gate's copy, and goes on after them.
    backup(&dir("gate"), &dir("copied"));
    backup(&dir("log"), &dir("whole"));
    backup(&dir("night"), &dir("mended"));
    assert_eq!(open(&dir("mended")).take_back(&dir("copied").join("copy.sqlite")).unwrap(), (1, 3));
    // Nothing is left to take the second time.
    assert_eq!(open(&dir("mended")).take_back(&dir("copied").join("copy.sqlite")).unwrap(), (3, 3));
    let (mended, whole) = (open(&dir("mended")), open(&dir("whole")));
    assert_eq!(mended.root(3).unwrap(), whole.root(3).unwrap());
    drop((mended, whole));
    let mended = run(&dir("mended"), &dir("gate"), NOW).await;
    let next = mended.placed(4).await;
    assert_eq!(next.index, 3);
    assert_eq!(mended.health().await, 200);
    for r in [&first, &lost, &last, &next] {
        mended.trust.verify(r).unwrap();
        let now = mended.sequencer.read(|l| l.receipt(r.index)).unwrap();
        assert_eq!(now.line, r.line, "place {} holds the line its receipt says", r.index);
    }
}

#[tokio::test]
async fn an_empty_log_with_the_old_key_takes_no_line_either() {
    let t = tempfile::tempdir().unwrap();
    let dir = |n: &str| t.path().join(n);
    run(&dir("log"), &dir("gate"), NOW).await.placed(1).await;
    let after = run(&dir("lost"), &dir("gate"), NOW).await;
    assert_eq!(after.line(2).await.0, 503);
    assert!(matches!(after.sequencer.standing(), Standing::Behind(_)));
}

#[tokio::test]
async fn a_line_waits_for_a_gate_that_starts_a_moment_later() {
    let t = tempfile::tempdir().unwrap();
    let r = run(&t.path().join("log"), &t.path().join("gate"), Duration::from_secs(2)).await;
    assert_eq!(r.health().await, 200);
    assert_eq!(r.placed(1).await.index, 0);
}

#[tokio::test]
async fn while_the_gate_does_not_answer_after_a_start_a_line_is_told_to_come_again() {
    let t = tempfile::tempdir().unwrap();
    let r = run(&t.path().join("log"), &t.path().join("gate"), Duration::from_secs(6)).await;
    let (status, said) = r.line(1).await;
    assert_eq!(status, 503, "{said}");
    assert!(said["detail"].as_str().unwrap().contains("try again"), "{said}");
    // And no pause is made up, or place given, for what was not taken.
    assert_eq!(r.sequencer.read(|l| l.size()).unwrap(), 0);
    for _ in 0..100 {
        if r.sequencer.standing() == Standing::Whole {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(r.placed(1).await.index, 0);
}

#[test]
fn lines_are_taken_back_only_from_a_copy_of_this_log() {
    let t = tempfile::tempdir().unwrap();
    let line = |n: u8| record_core::Line { kind: record_core::Kind::Entry, time_ms: 1000 + u64::from(n), tag: [n; 32], hash: [n; 32] };
    let (mut log, mut other, mut short) = (open(&t.path().join("a")), open(&t.path().join("b")), open(&t.path().join("c")));
    log.append(&[line(1), line(2)]).unwrap();
    other.append(&[line(1), line(3), line(4)]).unwrap();
    short.append(&[line(1)]).unwrap();
    for from in ["b", "c"] {
        assert!(log.take_back(&t.path().join(from).join("log.sqlite")).is_err(), "{from}");
        assert_eq!(log.size().unwrap(), 2);
    }
    assert!(log.take_back(&t.path().join("none.sqlite")).is_err());
}
