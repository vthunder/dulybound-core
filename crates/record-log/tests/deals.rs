//! A deal written and read through the service, end to end: signed entries
//! in, lines in the log, receipts out, the deal read back by its parties.

use std::sync::Arc;
use std::time::Duration;

use base64::prelude::*;
use browserid_core::device::{AccessCert, Binding, DeviceCert, Holder, HolderMatcher, Purpose, ScopeEntry, Warrant};
use browserid_core::{Assertion, KeyPair, StatusRef};
use record_core::deal::{deal_digest, Entry, Kind};
use record_core::keys::key;
use record_core::tags::{commitment, entry_tag};
use record_core::{Receipt, Trust};
use record_log::deals::Deals;
use record_log::http::{router, App};
use record_log::log::Log;
use record_log::sequencer::{Options, Sequencer};
use record_log::signed::{Settings, Signed, Verify};
use record_log::store::Store;
use serde_json::{json, Value};

const AUDIENCE: &str = "https://record.test";
const ISSUER: &str = "idp.test";
const BUYER: &str = "buyer-agent@buyer.test";
const SELLER: &str = "seller-agent@seller.test";
const PAY: &str = "paymaster@pay.test";
const JUDGE: &str = "adjudicator@judge.test";

/// An agent with a grant from a person, as BrowserID has it: the agent's
/// access key signs, under the person's grant.
struct Agent {
    name: &'static str,
    person: String,
    access: KeyPair,
    owner: KeyPair,
    scopes: Vec<&'static str>,
}

impl Agent {
    fn new(name: &'static str, scopes: &[&'static str]) -> Self {
        let person = format!("person@{}", name.split('@').nth(1).unwrap());
        Self { name, person, access: KeyPair::generate(), owner: KeyPair::generate(), scopes: scopes.to_vec() }
    }

    fn presentation(&self, issuer: &KeyPair, audience: &str) -> String {
        let hour = chrono::Duration::hours(1);
        let warrant = Warrant::create_v2(
            &self.person,
            self.name,
            Binding::Holder { matcher: HolderMatcher::new("ag.k1").unwrap() },
            audience,
            self.scopes.iter().map(|s| ScopeEntry::Bare((*s).into())).collect(),
            hour,
            &self.owner,
            StatusRef { uri: "https://idp.test/status".into(), idx: 1 },
        )
        .unwrap();
        let config = DeviceCert::create(ISSUER, &self.owner.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(), vec![self.person.clone()], hour, issuer, None).unwrap();
        format!(
            "{}~{}~{}~{}",
            AccessCert::create(ISSUER, self.name, Holder::new("ag.k1").unwrap(), &self.access.public_key(), hour, issuer, None).unwrap().encoded(),
            Assertion::create(audience, chrono::Duration::minutes(5), &self.access).unwrap().encoded(),
            warrant.encoded(),
            config.encoded(),
        )
    }

    fn sign(&self, issuer: &KeyPair, entry: &Entry) -> Signed {
        Signed {
            entry: BASE64_URL_SAFE_NO_PAD.encode(entry.bytes()),
            presentation: self.presentation(issuer, AUDIENCE),
            signature: BASE64_URL_SAFE_NO_PAD.encode(self.access.sign(&Signed::message(entry))),
        }
    }
}

struct World {
    url: String,
    http: reqwest::Client,
    issuer: KeyPair,
    trust: Trust,
    _dir: tempfile::TempDir,
}

impl World {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let issuer = KeyPair::generate();
        let log = Log::open(&dir.path().join("log.sqlite"), &dir.path().join("public"), key("record.test/log", &[9; 32]).unwrap()).unwrap();
        let trust = Trust::new(log.verifier_key(), &[]).unwrap();
        let sequencer = Sequencer::start(log, Options { gather: Duration::from_millis(10), witnesses: Vec::new() });
        let verify = Verify::new(&Settings { audience: AUDIENCE.into(), accepted_fallbacks: vec![ISSUER.into()], trust_issuers: vec![(ISSUER.into(), issuer.public_key().to_typed())], dev: true }).unwrap();
        let deals = Arc::new(Deals::new(sequencer.clone(), Store::open(&dir.path().join("store.sqlite")).unwrap(), verify));
        let app = App { sequencer, countersigners: Vec::new(), admin_token: String::new(), gate_token: "gate-token".into() };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let public = dir.path().join("public");
        tokio::spawn(async move { axum::serve(listener, router(app, Some(deals), public)).await.unwrap() });
        Self { url, http: reqwest::Client::new(), issuer, trust, _dir: dir }
    }

    async fn write(&self, by: &Agent, entry: &Entry, key: Option<&[u8; 32]>) -> (u16, Value) {
        let mut body = serde_json::to_value(by.sign(&self.issuer, entry)).unwrap();
        if let Some(key) = key {
            body["key"] = json!(BASE64_URL_SAFE_NO_PAD.encode(key));
        }
        let r = self.http.post(format!("{}/v1/entries", self.url)).json(&body).send().await.unwrap();
        (r.status().as_u16(), r.json().await.unwrap())
    }

    async fn get(&self, by: &Agent, path: &str) -> (u16, Value) {
        let r = self.http.get(format!("{}{path}", self.url)).header("authorization", format!("BrowserID {}", by.presentation(&self.issuer, AUDIENCE))).send().await.unwrap();
        (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
    }
}

fn entry(kind: Kind, by: &str, deal: Option<&str>, body: Value) -> Entry {
    Entry { v: 1, deal: deal.map(str::to_owned), kind, by: by.into(), body }
}

fn proposal(salt: &str) -> Entry {
    proposal_with(salt, 1800)
}

fn proposal_with(salt: &str, review_secs: u64) -> Entry {
    let soon = chrono::Utc::now().timestamp() as u64 + 3600;
    entry(
        Kind::Proposal,
        BUYER,
        None,
        json!({
            "mode": "commitment", "commitment": format!("sha256:{salt}"),
            "parties": { "proposer": BUYER, "acceptor": SELLER },
            "roles": { "payer": BUYER, "payee": SELLER },
            "adjudicator": JUDGE, "paymaster": PAY, "payment": "on_completion",
            "contribution": { "recipient": null, "fn": "max", "amount": "0.01", "percentage": 0.01 },
            "schedule": { "deliver_secs": 3600, "review_secs": review_secs, "max_revisions": 1 },
            "expires_at": soon,
        }),
    )
}

#[tokio::test]
async fn a_deal_is_written_entry_by_entry_and_read_back_with_receipts() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let key = [5u8; 32];

    let p = proposal("a1");
    let (status, opened) = w.write(&buyer, &p, Some(&key)).await;
    assert_eq!(status, 200, "{opened}");
    let id = opened["deal"].as_str().unwrap().to_owned();
    assert_eq!(id, record_core::deal::deal_id(&p.digest()));
    assert_eq!(opened["status"]["state"], "proposed");

    let steps: [(&Agent, Kind, Value, &str); 5] = [
        (&seller, Kind::Acceptance, json!({}), "accepted"),
        (&pay, Kind::Approved, json!({ "held": false }), "awaiting"),
        (&seller, Kind::Delivery, json!({ "commitment": "sha256:dd" }), "review"),
        (&buyer, Kind::Acknowledgement, json!({}), "acknowledged"),
        (&pay, Kind::Paid, json!({ "accepted": "acknowledged", "late": false }), "paid"),
    ];
    for (i, (by, kind, body, state)) in steps.into_iter().enumerate() {
        let (status, got) = w.write(by, &entry(kind, by.name, Some(&id), body), None).await;
        assert_eq!(status, 200, "{kind:?}: {got}");
        assert_eq!((got["n"].as_u64(), got["status"]["state"].as_str()), (Some(i as u64 + 1), Some(state)), "{got}");
    }

    // The buyer reads the deal: six entries, in order, each with a receipt
    // that checks against the log's key, for a line made with the deal's key.
    let (status, deal) = w.get(&buyer, &format!("/v1/deals/{id}")).await;
    assert_eq!(status, 200, "{deal}");
    assert_eq!(deal["key"], BASE64_URL_SAFE_NO_PAD.encode(key));
    assert_eq!(deal["status"]["state"], "paid");
    let entries = deal["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 6);
    let digest = deal_digest(&id).unwrap();
    let mut last_time = 0;
    for (n, e) in entries.iter().enumerate() {
        let receipt: Receipt = serde_json::from_value(e["receipt"].clone()).unwrap();
        let checked = w.trust.verify(&receipt).unwrap();
        assert_eq!(checked.index, e["index"].as_u64().unwrap());
        assert_eq!(checked.line.tag, entry_tag(&key, &digest, n as u64));
        let signed: Signed = serde_json::from_value(e["signed"].clone()).unwrap();
        assert_eq!(checked.line.hash, commitment(&key, &signed.bytes()));
        assert!(checked.line.time_ms >= last_time);
        last_time = checked.line.time_ms;
        assert_eq!(Some(checked.line.time_ms), e["time_ms"].as_u64());
    }

    // For the JavaScript verifier's tests (js/test/fixtures/deal.json).
    if let Ok(path) = std::env::var("RECORD_WRITE_FIXTURE") {
        let log = w.http.get(format!("{}/v1/keys", w.url)).send().await.unwrap().json::<Value>().await.unwrap();
        std::fs::write(path, serde_json::to_string_pretty(&json!({ "keys": log, "view": deal })).unwrap()).unwrap();
    }

    // The paymaster sees it in its list; someone else sees nothing at all.
    let (_, listed) = w.get(&pay, "/v1/deals").await;
    assert_eq!(listed["deals"][0]["id"], id.as_str());
    let stranger = Agent::new("someone@elsewhere.test", &["record:write"]);
    assert_eq!(w.get(&stranger, &format!("/v1/deals/{id}")).await.0, 404);
    assert_eq!(w.get(&stranger, "/v1/deals").await.1["deals"], json!([]));
    // `after` gives only what is new.
    let (_, tail) = w.get(&seller, &format!("/v1/deals/{id}?after=4")).await;
    assert_eq!(tail["entries"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn the_log_refuses_what_does_not_fit_and_says_which_rule() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let rule = |r: (u16, Value)| (r.0, r.1["error"].as_str().unwrap_or_default().to_owned());

    // A proposal needs its key; one deal per proposal.
    let p = proposal("b2");
    assert_eq!(rule(w.write(&buyer, &p, None).await), (400, "no_key".into()));
    let (_, opened) = w.write(&buyer, &p, Some(&[6; 32])).await;
    let id = opened["deal"].as_str().unwrap().to_owned();
    assert_eq!(rule(w.write(&buyer, &p, Some(&[6; 32])).await), (409, "wrong_state".into()));

    // Out of turn, by the wrong party, for no deal.
    let accept = entry(Kind::Acceptance, SELLER, Some(&id), json!({}));
    assert_eq!(rule(w.write(&pay, &entry(Kind::Approved, PAY, Some(&id), json!({ "held": false })), None).await), (409, "wrong_state".into()));
    assert_eq!(rule(w.write(&buyer, &entry(Kind::Acceptance, BUYER, Some(&id), json!({})), None).await), (409, "wrong_writer".into()));
    assert_eq!(rule(w.write(&seller, &entry(Kind::Acceptance, SELLER, Some("agr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), json!({})), None).await), (404, "no_deal".into()));

    // Signed by someone other than `by`; a signature over another entry; a
    // grant without the scope; a presentation for another address.
    assert_eq!(rule(w.write(&buyer, &accept, None).await), (401, "wrong_signer".into()));
    let mut forged = serde_json::to_value(seller.sign(&w.issuer, &accept)).unwrap();
    forged["signature"] = json!(BASE64_URL_SAFE_NO_PAD.encode(seller.access.sign(b"something else")));
    let r = w.http.post(format!("{}/v1/entries", w.url)).json(&forged).send().await.unwrap();
    assert_eq!((r.status().as_u16(), r.json::<Value>().await.unwrap()["error"].clone()), (401, json!("bad_signature")));
    let reader = Agent { scopes: vec!["record:read"], ..Agent::new(SELLER, &[]) };
    assert_eq!(rule(w.write(&reader, &accept, None).await), (403, "no_scope".into()));
    let mut elsewhere = serde_json::to_value(seller.sign(&w.issuer, &accept)).unwrap();
    elsewhere["presentation"] = json!(seller.presentation(&w.issuer, "https://elsewhere.test"));
    let r = w.http.post(format!("{}/v1/entries", w.url)).json(&elsewhere).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);

    // Nothing refused left a trace: the deal has its proposal and no more,
    // and the acceptance still goes in as entry 1.
    let (_, deal) = w.get(&buyer, &format!("/v1/deals/{id}")).await;
    assert_eq!(deal["entries"].as_array().unwrap().len(), 1);
    let (status, got) = w.write(&seller, &accept, None).await;
    assert_eq!((status, got["n"].as_u64()), (200, Some(1)), "{got}");
}

#[tokio::test]
async fn a_reader_waits_for_the_next_entry_instead_of_polling() {
    let w = Arc::new(World::start().await);
    let (buyer, seller) = (Agent::new(BUYER, &["record:write"]), Arc::new(Agent::new(SELLER, &["record:write"])));
    let (_, opened) = w.write(&buyer, &proposal("c3"), Some(&[7; 32])).await;
    let id = opened["deal"].as_str().unwrap().to_owned();

    // Nothing new: the read comes back empty when its wait is up.
    let started = std::time::Instant::now();
    let (_, quiet) = w.get(&buyer, &format!("/v1/deals/{id}?after=0&wait=1")).await;
    assert_eq!(quiet["entries"], json!([]));
    assert!(started.elapsed() >= Duration::from_millis(900));

    // An entry arrives while a read waits: the read returns with it at once.
    let writer = {
        let (w, seller, id) = (w.clone(), seller.clone(), id.clone());
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            w.write(&seller, &entry(Kind::Acceptance, SELLER, Some(&id), json!({})), None).await
        })
    };
    let started = std::time::Instant::now();
    let (_, woke) = w.get(&buyer, &format!("/v1/deals/{id}?after=0&wait=20")).await;
    assert_eq!(woke["entries"][0]["n"], 1);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(writer.await.unwrap().0, 200);
}

#[tokio::test]
async fn content_is_kept_under_its_hash_for_the_deals_members() {
    let w = World::start().await;
    let (buyer, seller) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]));
    let (_, opened) = w.write(&buyer, &proposal("d4"), Some(&[8; 32])).await;
    let id = opened["deal"].as_str().unwrap().to_owned();
    let auth = |a: &Agent| format!("BrowserID {}", a.presentation(&w.issuer, AUDIENCE));
    let body = b"the work, delivered".to_vec();
    let hash = format!("sha256:{}", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&body)));
    let at = |h: &str| format!("{}/v1/deals/{id}/content/{h}", w.url);

    let put = |h: String, who: String| w.http.put(at(&h)).header("authorization", who).body(body.clone()).send();
    assert_eq!(put("sha256:00".into(), auth(&seller)).await.unwrap().status(), 400);
    assert_eq!(put(hash.clone(), auth(&seller)).await.unwrap().status(), 200);
    let got = w.http.get(at(&hash)).header("authorization", auth(&buyer)).send().await.unwrap();
    assert_eq!((got.status().as_u16(), got.bytes().await.unwrap().to_vec()), (200, body.clone()));

    let stranger = Agent::new("someone@elsewhere.test", &["record:write"]);
    assert_eq!(w.http.get(at(&hash)).header("authorization", auth(&stranger)).send().await.unwrap().status(), 404);
    assert_eq!(w.http.get(at(&hash)).send().await.unwrap().status(), 401);
    // Only whoever put it there removes it.
    assert_eq!(w.http.delete(at(&hash)).header("authorization", auth(&buyer)).send().await.unwrap().status(), 404);
    assert_eq!(w.http.delete(at(&hash)).header("authorization", auth(&seller)).send().await.unwrap().status(), 200);
    assert_eq!(w.http.get(at(&hash)).header("authorization", auth(&buyer)).send().await.unwrap().status(), 404);
}

#[tokio::test]
async fn a_dispute_the_log_would_not_take_counts_from_the_line_a_gate_stamped() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let key = [3u8; 32];
    // One second to review.
    let (_, opened) = w.write(&buyer, &proposal_with("e5", 1), Some(&key)).await;
    let id = opened["deal"].as_str().unwrap().to_owned();
    w.write(&seller, &entry(Kind::Acceptance, SELLER, Some(&id), json!({})), None).await;
    w.write(&pay, &entry(Kind::Approved, PAY, Some(&id), json!({ "held": false })), None).await;
    let (_, delivered) = w.write(&seller, &entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": "sha256:dd" })), None).await;
    let delivered_ms = delivered["time_ms"].as_u64().unwrap();

    // The buyer's dispute never reaches the log in time, but a gate stamped
    // a line for it half a second after the delivery.
    let dispute = entry(Kind::Dispute, BUYER, Some(&id), json!({ "note": "sha256:ee" }));
    let stamp = json!({
        "tag": hex::encode(record_core::tags::stamp_tag(&key, &deal_digest(&id).unwrap(), 0)),
        "hash": hex::encode(record_core::tags::stamp_commitment(&key, &dispute.bytes())),
        "time_ms": delivered_ms + 500,
    });
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let post = |token: &'static str| w.http.post(format!("{}/v1/stamped", w.url)).bearer_auth(token).json(&stamp).send();
    assert_eq!(post("not-the-gate").await.unwrap().status(), 401);
    let placed: Value = post("gate-token").await.unwrap().json().await.unwrap();
    // Handing it in again answers with the same place.
    assert_eq!(post("gate-token").await.unwrap().json::<Value>().await.unwrap()["index"], placed["index"]);

    // The review deadline has passed, and the deal is held, not silent.
    let (_, deal) = w.get(&pay, &format!("/v1/deals/{id}")).await;
    assert_eq!(deal["status"]["state"], "held", "{deal}");
    // Another late dispute is refused; the one the line stands for is taken,
    // and counts from the stamp.
    let other = entry(Kind::Dispute, BUYER, Some(&id), json!({ "note": "sha256:ff" }));
    assert_eq!(w.write(&buyer, &other, None).await.1["error"], "too_late");
    let (status, taken) = w.write(&buyer, &dispute, None).await;
    assert_eq!((status, taken["status"]["state"].as_str()), (200, Some("disputed")), "{taken}");
    let (_, deal) = w.get(&seller, &format!("/v1/deals/{id}")).await;
    assert_eq!(deal["deal"]["phase"]["at_ms"], delivered_ms + 500);
    assert_eq!(deal["entries"].as_array().unwrap().len(), 5);
}

#[tokio::test]
async fn a_service_writes_and_reads_through_the_client_and_checks_what_it_reads() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let key = [4u8; 32];
    let keys: Value = w.http.get(format!("{}/v1/keys", w.url)).send().await.unwrap().json().await.unwrap();
    let client = record_client::Client::new(&w.url, Some(Trust::new(keys["log"].as_str().unwrap(), &[]).unwrap()));
    let write = |by: &Agent, e: Entry| record_client::sign(&e, &by.presentation(&w.issuer, AUDIENCE), by.access.secret_bytes()).unwrap();

    let opened = client.write(&write(&buyer, proposal("f6")), Some(&key)).await.unwrap();
    let id = opened.deal.clone();
    client.write(&write(&seller, entry(Kind::Acceptance, SELLER, Some(&id), json!({}))), None).await.unwrap();
    // A refusal carries its rule.
    let early = client.write(&write(&seller, entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": "sha256:dd" }))), None).await.unwrap_err();
    assert_eq!(early.rule(), Some("wrong_state"));
    client.write(&write(&pay, entry(Kind::Approved, PAY, Some(&id), json!({ "held": false }))), None).await.unwrap();

    // The paymaster finds the deal in its list and reads it, checked.
    let me = pay.presentation(&w.issuer, AUDIENCE);
    assert_eq!(client.deals(&me).await.unwrap()[0].id, id);
    let view = client.deal(&me, &id, None, 0).await.unwrap();
    assert_eq!((view.key, view.entries.len()), (key, 3));
    assert!(matches!(view.status(), record_core::deal::Status::Awaiting { .. }));
    assert_eq!(view.last(Kind::Approved).unwrap().n, 2);
    assert!(view.entries.iter().all(|e| e.time_ms > 0));

    // Content goes in and comes back under its hash.
    let hash = client.put(&seller.presentation(&w.issuer, AUDIENCE), &id, b"the work".to_vec()).await.unwrap();
    assert_eq!(client.get(&me, &id, &hash).await.unwrap(), b"the work");

    // A client that trusts another log refuses what this one serves.
    let other = record_client::Client::new(&w.url, Some(Trust::new(&record_core::keys::key("record.test/log", &[1; 32]).unwrap().verifier_key, &[]).unwrap()));
    assert!(matches!(other.deal(&me, &id, None, 0).await, Err(record_client::Error::Unchecked(_))));
}
