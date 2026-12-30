//! Against a real litewitness (filippo.io/torchwood), when one is running:
//!
//! ```text
//! WITNESS_URL=http://localhost:7380 WITNESS_VKEY='witness.test/w+...' \
//!   cargo test -p record-log --test litewitness -- --ignored --nocapture
//! ```
//!
//! The witness must know the log: `witnessctl add-log -origin record.test/log`
//! and `add-key` with the key this test prints when run with `PRINT_LOG_KEY=1`.

use record_core::keys::key;
use record_core::{Kind, Line, Trust};
use record_log::log::Log;
use record_log::witness::{Witness, WitnessError};

fn log_key() -> record_core::keys::Key {
    key("record.test/log", &[42; 32]).unwrap()
}

#[test]
#[ignore = "prints the test log's verifier key"]
fn print_log_key() {
    println!("{}", log_key().verifier_key);
}

#[tokio::test]
#[ignore = "needs a running litewitness"]
async fn a_stock_witness_countersigns_our_states() {
    let witness = Witness::new(&std::env::var("WITNESS_URL").unwrap(), &std::env::var("WITNESS_VKEY").unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut log = Log::open(&dir.path().join("log.sqlite"), &dir.path().join("public"), log_key()).unwrap();
    let trust = Trust::new(log.verifier_key(), &[&std::env::var("WITNESS_VKEY").unwrap()]).unwrap();
    let http = reqwest::Client::new();
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;

    // It says how far it signed, also to a log that has lost everything.
    let last = async |log: &Log| {
        let state = log.sign_to_ask(now()).unwrap();
        witness.last_size(&http, &state.note, state.size == 0).await.unwrap()
    };
    assert_eq!(last(&log).await, 0);

    let mut signed = 0u64; // the size the witness last signed
    let mut n = 0u64;
    for batch in [3u64, 300, 1] {
        let lines: Vec<Line> = (n..n + batch).map(|i| Line { kind: Kind::Entry, time_ms: now(), tag: [i as u8; 32], hash: [7; 32] }).collect();
        log.append(&lines).unwrap();
        n += batch;
        let state = log.sign_state(now()).unwrap();
        let sig = loop {
            let proof = log.consistency(signed, state.size).unwrap();
            match witness.countersign(&http, signed, &proof, &state.note).await {
                Ok(sig) => break sig,
                Err(WitnessError::Behind(size)) => signed = size,
                Err(e) => panic!("{e}"),
            }
        };
        signed = state.size;
        log.publish(state.size, &[sig]).unwrap();
        let v = trust.verify(&log.receipt(n - 1).unwrap()).unwrap();
        println!("size {n}: receipt for line {} checked; signed at {:?}", v.index, v.signed_at);
        assert_eq!(last(&log).await, n);
        let lost = tempfile::tempdir().unwrap();
        let mut lost = Log::open(&lost.path().join("log.sqlite"), &lost.path().join("public"), log_key()).unwrap();
        assert_eq!(last(&lost).await, n, "asked by an empty log");
        lost.append(&[Line { kind: Kind::Entry, time_ms: now(), tag: [1; 32], hash: [7; 32] }]).unwrap();
        assert_eq!(last(&lost).await, n, "asked by a log put back");
    }
}
