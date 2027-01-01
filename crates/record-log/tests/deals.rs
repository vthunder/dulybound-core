//! A deal written and read through the service, end to end: signed entries
//! in, lines in the log, receipts out, the deal read back by its parties.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use base64::prelude::*;
use browserid_core::device::{AccessCert, Binding, DeviceCert, Holder, HolderMatcher, Purpose, ScopeEntry, Warrant};
use browserid_core::{Assertion, KeyPair, StatusRef};
use record_core::deal::{deal_digest, Entry, Kind};
use record_core::keys::key;
use record_core::full::halves;
use record_core::tags::{commitment, entry_tag};
use record_core::{Receipt, Trust};
use record_log::deals::{Deals, Limits};
use record_log::http::{router, App};
use record_log::log::Log;
use record_log::sequencer::{Options, Sequencer, Submission};
use record_log::signed::{Settings, Signed, Verify};
use record_log::store::{Caller, Most, New, Store};
use record_log::witness::Witness;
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

    /// A presentation to read with. One to sign an entry with lives longer:
    /// made in the same second they would otherwise be the same, and the
    /// record takes no reads on one that signed an entry.
    fn presentation(&self, issuer: &KeyPair, audience: &str) -> String {
        self.present(issuer, audience, 4)
    }

    fn present(&self, issuer: &KeyPair, audience: &str, minutes: i64) -> String {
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
            Assertion::create(audience, chrono::Duration::minutes(minutes), &self.access).unwrap().encoded(),
            warrant.encoded(),
            config.encoded(),
        )
    }

    fn sign(&self, issuer: &KeyPair, entry: &Entry) -> Signed {
        Signed {
            entry: BASE64_URL_SAFE_NO_PAD.encode(entry.bytes()),
            presentation: self.present(issuer, AUDIENCE, 5),
            signature: BASE64_URL_SAFE_NO_PAD.encode(self.access.sign(&Signed::message(entry))),
        }
    }
}

struct World {
    url: String,
    http: reqwest::Client,
    issuer: KeyPair,
    trust: Trust,
    sequencer: Sequencer,
    deals: Arc<Deals>,
    dir: tempfile::TempDir,
}

impl World {
    async fn start() -> Self {
        Self::open(tempfile::tempdir().unwrap(), KeyPair::generate()).await
    }

    /// The record started again on the same files.
    async fn restart(self) -> Self {
        Self::open(self.dir, self.issuer).await
    }

    async fn open(dir: tempfile::TempDir, issuer: KeyPair) -> Self {
        Self::with(dir, issuer, Duration::from_millis(10), Vec::new()).await
    }

    /// A record that gathers lines for `gather` before it places them.
    async fn gathering(gather: Duration) -> Self {
        Self::with(tempfile::tempdir().unwrap(), KeyPair::generate(), gather, Vec::new()).await
    }

    /// A record that waits for a gate's word before a deadline counts.
    async fn gated() -> Self {
        Self::built(tempfile::tempdir().unwrap(), KeyPair::generate(), Duration::from_millis(10), Vec::new(), Deals::with_gate).await
    }

    async fn with(dir: tempfile::TempDir, issuer: KeyPair, gather: Duration, witnesses: Vec<Witness>) -> Self {
        Self::built(dir, issuer, gather, witnesses, |d| d).await
    }

    async fn limited(limits: Limits) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().to_owned();
        Self::built(dir, KeyPair::generate(), Duration::from_millis(10), Vec::new(), move |d| d.with_limits(limits, &at)).await
    }

    async fn put(&self, by: &Agent, id: &str, bytes: &[u8]) -> (u16, Value) {
        let url = format!("{}/v1/deals/{id}/content/{}", self.url, record_core::signed::content_hash(bytes));
        let r = self.http.put(url).header("authorization", format!("BrowserID {}", by.presentation(&self.issuer, AUDIENCE))).body(bytes.to_vec()).send().await.unwrap();
        (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
    }

    async fn built(dir: tempfile::TempDir, issuer: KeyPair, gather: Duration, witnesses: Vec<Witness>, more: impl FnOnce(Deals) -> Deals) -> Self {
        let log = Log::open(&dir.path().join("log.sqlite"), &dir.path().join("public"), key("record.test/log", &[9; 32]).unwrap()).unwrap();
        let trust = Trust::new(log.verifier_key(), &[]).unwrap();
        log.only_grows().unwrap();
        let sequencer = Sequencer::start(log, Options { gather, witnesses, ..Options::default() });
        let verify = Verify::new(&Settings { audience: AUDIENCE.into(), accepted_fallbacks: vec![ISSUER.into()], trust_issuers: vec![(ISSUER.into(), issuer.public_key().to_typed())], dev: true }).unwrap();
        let deals = Arc::new(more(Deals::new(sequencer.clone(), Store::open(&dir.path().join("store.sqlite")).unwrap(), verify).with_retiring("retire-token".into())));
        deals.repair().unwrap();
        let served = deals.clone();
        let app = App { sequencer: sequencer.clone(), countersigners: Vec::new(), admin_token: String::new(), gate_token: "gate-token".into() };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let public = dir.path().join("public");
        tokio::spawn(async move { axum::serve(listener, router(app, Some(served), public)).await.unwrap() });
        Self { url, http: reqwest::Client::new(), issuer, trust, sequencer, deals, dir }
    }

    async fn write(&self, by: &Agent, e: &Draft, key: Option<&[u8; 32]>) -> (u16, Value) {
        let mut body = serde_json::to_value(by.sign(&self.issuer, &e.entry)).unwrap();
        if let Some(private) = &e.private {
            body["private"] = private.clone();
        }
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

/// An entry to sign, and its private half.
#[derive(Clone)]
struct Draft {
    entry: Entry,
    private: Option<Value>,
}

/// For a kind of two halves, `body` is `{"public": .., "private": ..}`.
fn entry(kind: Kind, by: &str, deal: Option<&str>, body: Value) -> Draft {
    let (body, private) = if kind.has_halves() {
        let (body, half) = halves(body["public"].clone(), body["private"].clone(), &rand::random());
        (body, Some(half))
    } else {
        (body, None)
    };
    Draft { entry: Entry { v: 1, deal: deal.map(str::to_owned), kind, by: by.into(), body, carries: Vec::new() }, private }
}

impl World {
    /// The entries of `kinds` as the deal holds them, signed.
    async fn signed(&self, by: &Agent, id: &str, kinds: &[&str]) -> Vec<Signed> {
        let (_, deal) = self.get(by, &format!("/v1/deals/{id}")).await;
        let all: Vec<Signed> = deal["entries"].as_array().unwrap().iter().map(|e| serde_json::from_value(e["signed"].clone()).unwrap()).collect();
        kinds.iter().map(|k| all.iter().rfind(|s| serde_json::to_value(s.entry().unwrap().kind).unwrap() == *k).unwrap().clone()).collect()
    }

    async fn approval(&self, pay: &Agent, id: &str) -> Draft {
        let mut e = entry(Kind::Approved, PAY, Some(id), json!({ "public": {}, "private": { "held": false } }));
        e.entry.carries = self.signed(pay, id, &["proposal", "acceptance"]).await;
        e
    }

    async fn public(&self, query: &str) -> Value {
        self.http.get(format!("{}/v1/public{query}", self.url)).send().await.unwrap().json().await.unwrap()
    }
}

fn paid() -> Value {
    json!({ "accepted": "acknowledged", "late": false, "value_band": "1-10", "currency": "USD" })
}

fn proposal(salt: &str) -> Draft {
    proposal_with(salt, 1800)
}

fn proposal_with(salt: &str, review_secs: u64) -> Draft {
    let soon = chrono::Utc::now().timestamp() as u64 + 3600;
    entry(
        Kind::Proposal,
        BUYER,
        None,
        json!({
            "public": {
                "parties": { "proposer": BUYER, "acceptor": SELLER },
                "roles": { "payer": BUYER, "payee": SELLER },
                "adjudicator": JUDGE, "paymaster": PAY,
            },
            "private": {
                "mode": "commitment", "commitment": record_core::signed::content_hash(salt.as_bytes()), "payment": "on_completion",
                "price": { "amount": "5.00", "currency": "USD" },
                "contribution": { "recipient": null, "fn": "max", "amount": "0.01", "percentage": 0.01 },
                "schedule": { "deliver_secs": 3600, "review_secs": review_secs, "max_revisions": 1 },
                "expires_at": soon,
            },
        }),
    )
}

/// A proposal with its private half changed.
fn proposal_in(salt: &str, change: impl FnOnce(&mut Value)) -> Draft {
    let mut p = proposal(salt);
    let mut half = p.private.take().unwrap();
    change(&mut half);
    p.entry.body["private"] = json!(record_core::full::private_hash(&half));
    p.private = Some(half);
    p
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
    assert_eq!(id, record_core::deal::deal_id(&p.entry.digest()));
    assert_eq!(opened["status"]["state"], "proposed");

    let steps: [(&Agent, Kind, Value, &str); 5] = [
        (&seller, Kind::Acceptance, json!({}), "accepted"),
        (&pay, Kind::Approved, json!(null), "awaiting"),
        (&seller, Kind::Delivery, json!({ "commitment": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" }), "review"),
        (&buyer, Kind::Acknowledgement, json!({}), "acknowledged"),
        (&pay, Kind::Paid, paid(), "paid"),
    ];
    for (i, (by, kind, body, state)) in steps.into_iter().enumerate() {
        let e = if kind == Kind::Approved { w.approval(&pay, &id).await } else { entry(kind, by.name, Some(&id), body) };
        let (status, got) = w.write(by, &e, None).await;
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
        // A public entry's line holds its plain hash; a private one's means
        // nothing without the deal's key.
        if matches!(n, 2 | 5) {
            assert_eq!((checked.line.kind, checked.line.hash), (record_core::Kind::Public, record_core::public::line_hash(&signed)));
        } else {
            assert_eq!((checked.line.kind, checked.line.hash), (record_core::Kind::Entry, commitment(&key, &signed.bytes())));
        }
        assert!(checked.line.time_ms >= last_time);
        last_time = checked.line.time_ms;
        assert_eq!(Some(checked.line.time_ms), e["time_ms"].as_u64());
    }

    // For the JavaScript verifier's tests (js/test/fixtures/deal.json).
    if let Ok(path) = std::env::var("RECORD_WRITE_FIXTURE") {
        let log = w.http.get(format!("{}/v1/keys", w.url)).send().await.unwrap().json::<Value>().await.unwrap();
        let public = w.public("").await["entries"].clone();
        std::fs::write(path, serde_json::to_string_pretty(&json!({ "keys": log, "audience": AUDIENCE, "issuerKey": w.issuer.public_key().to_typed(), "view": deal, "public": public })).unwrap()).unwrap();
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
    assert_eq!(rule(w.write(&pay, &entry(Kind::Approved, PAY, Some(&id), json!({ "public": {}, "private": { "held": false } })), None).await), (409, "wrong_state".into()));
    assert_eq!(rule(w.write(&buyer, &entry(Kind::Acceptance, BUYER, Some(&id), json!({})), None).await), (409, "wrong_writer".into()));
    assert_eq!(rule(w.write(&seller, &entry(Kind::Acceptance, SELLER, Some("agr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), json!({})), None).await), (404, "no_deal".into()));

    // Signed by someone other than `by`; a signature over another entry; a
    // grant without the scope; a presentation for another address.
    assert_eq!(rule(w.write(&buyer, &accept, None).await), (401, "wrong_signer".into()));
    let mut forged = serde_json::to_value(seller.sign(&w.issuer, &accept.entry)).unwrap();
    forged["signature"] = json!(BASE64_URL_SAFE_NO_PAD.encode(seller.access.sign(b"something else")));
    let r = w.http.post(format!("{}/v1/entries", w.url)).json(&forged).send().await.unwrap();
    assert_eq!((r.status().as_u16(), r.json::<Value>().await.unwrap()["error"].clone()), (401, json!("bad_signature")));
    let reader = Agent { scopes: vec!["record:read"], ..Agent::new(SELLER, &[]) };
    assert_eq!(rule(w.write(&reader, &accept, None).await), (403, "no_scope".into()));
    let mut elsewhere = serde_json::to_value(seller.sign(&w.issuer, &accept.entry)).unwrap();
    elsewhere["presentation"] = json!(seller.presentation(&w.issuer, "https://elsewhere.test"));
    let r = w.http.post(format!("{}/v1/entries", w.url)).json(&elsewhere).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);

    // Dated long ago, or not at all: nobody could check it later.
    for at in [json!(1), Value::Null] {
        let mut old = serde_json::to_value(seller.sign(&w.issuer, &accept.entry)).unwrap();
        let mut parts: Vec<String> = old["presentation"].as_str().unwrap().split('~').map(str::to_owned).collect();
        let mut token: Vec<String> = parts[1].split('.').map(str::to_owned).collect();
        let mut claims: Value = serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(&token[1]).unwrap()).unwrap();
        claims["iat"] = at;
        token[1] = BASE64_URL_SAFE_NO_PAD.encode(claims.to_string());
        parts[1] = token.join(".");
        old["presentation"] = json!(parts.join("~"));
        let r = w.http.post(format!("{}/v1/entries", w.url)).json(&old).send().await.unwrap();
        let said = r.json::<Value>().await.unwrap();
        assert!(said["error"] == "bad_presentation" && said["detail"].as_str().unwrap().contains("iat"), "{said}");
    }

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

/// What let a read in is asked again after its wait. Here the presentation is
/// spent meanwhile: it signs an entry, so others hold it.
#[tokio::test]
async fn a_read_that_waited_is_checked_again_before_it_answers() {
    let w = Arc::new(World::start().await);
    let (buyer, seller) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]));
    let (_, opened) = w.write(&buyer, &proposal("c4"), Some(&[7; 32])).await;
    let id = opened["deal"].as_str().unwrap().to_owned();
    let next = w.get(&seller, "/v1/entries").await.1["next"].clone();

    let accept = entry(Kind::Acceptance, SELLER, Some(&id), json!({}));
    let signed = seller.sign(&w.issuer, &accept.entry);
    let waiting = [format!("/v1/deals/{id}?after=0&wait=20"), format!("/v1/entries?after={next}&wait=20")].map(|path| {
        let ask = w.http.get(format!("{}{path}", w.url)).header("authorization", format!("BrowserID {}", signed.presentation));
        tokio::spawn(async move {
            let r = ask.send().await.unwrap();
            (r.status().as_u16(), r.json::<Value>().await.unwrap())
        })
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let r = w.http.post(format!("{}/v1/entries", w.url)).json(&signed).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    for read in waiting {
        let (status, got) = read.await.unwrap();
        assert_eq!((status, got["error"].as_str()), (401, Some("spent_presentation")), "{got}");
    }
}

/// An agent whose person cut it off comes back with a grant from somebody
/// else: it is in its first person's deals no more.
#[tokio::test]
async fn an_agent_under_a_strangers_grant_is_not_in_its_owners_deals() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let (_, opened) = w.write(&buyer, &proposal("i3"), Some(&[3; 32])).await;
    let id = opened["deal"].as_str().unwrap().to_owned();
    assert_eq!(w.write(&seller, &entry(Kind::Acceptance, SELLER, Some(&id), json!({})), None).await.0, 200);
    assert_eq!(w.write(&pay, &w.approval(&pay, &id).await, None).await.0, 200);

    // The same agent and access key; a stranger's grant.
    let other = Agent { access: seller.access.clone(), person: "stranger@evil.test".into(), ..Agent::new(SELLER, &["record:write"]) };
    let delivery = entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" }));
    // Also after the record started again on files from before it kept this.
    let mut w = w;
    for again in [false, true] {
        if again {
            rusqlite::Connection::open(w.dir.path().join("store.sqlite")).unwrap().execute_batch("DROP TABLE acting").unwrap();
            w = w.restart().await;
        }
        assert_eq!(w.get(&other, &format!("/v1/deals/{id}")).await.0, 404);
        assert_eq!(w.get(&other, "/v1/deals").await.1["deals"], json!([]));
        assert_eq!(w.get(&other, "/v1/entries").await.1["entries"], json!([]));
        let (status, got) = w.write(&other, &delivery, None).await;
        assert_eq!((status, got["error"].as_str()), (404, Some("no_deal")), "{got}");
        assert_eq!(w.get(&seller, &format!("/v1/deals/{id}")).await.0, 200);
        assert_eq!(w.get(&seller, "/v1/entries").await.1["entries"].as_array().unwrap().len(), 3);
    }
    assert_eq!(w.write(&seller, &delivery, None).await.0, 200);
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
    assert_eq!(put("sha256:0000000000000000000000000000000000000000000000000000000000000000".into(), auth(&seller)).await.unwrap().status(), 400);
    assert_eq!(put(hash.clone(), auth(&seller)).await.unwrap().status(), 200);
    let got = w.http.get(at(&hash)).header("authorization", auth(&buyer)).send().await.unwrap();
    assert_eq!((got.status().as_u16(), got.bytes().await.unwrap().to_vec()), (200, body.clone()));

    let stranger = Agent::new("someone@elsewhere.test", &["record:write"]);
    assert_eq!(w.http.get(at(&hash)).header("authorization", auth(&stranger)).send().await.unwrap().status(), 404);
    assert_eq!(w.http.get(at(&hash)).send().await.unwrap().status(), 401);
    // Two put it there: each takes back its own, and it goes with the last.
    assert_eq!(put(hash.clone(), auth(&buyer)).await.unwrap().status(), 200);
    // While the deal is under way it stays: it may be evidence.
    assert_eq!(w.http.delete(at(&hash)).header("authorization", auth(&seller)).send().await.unwrap().status(), 409);
    assert_eq!(w.write(&buyer, &entry(Kind::Withdrawal, BUYER, Some(&id), json!({})), None).await.0, 200);
    assert_eq!(w.http.delete(at(&hash)).header("authorization", auth(&buyer)).send().await.unwrap().status(), 200);
    assert_eq!(w.http.get(at(&hash)).header("authorization", auth(&buyer)).send().await.unwrap().status(), 200);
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
    w.write(&pay, &w.approval(&pay, &id).await, None).await;
    let (_, delivered) = w.write(&seller, &entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" })), None).await;
    let delivered_ms = delivered["time_ms"].as_u64().unwrap();

    // The buyer's dispute never reaches the log in time, but a gate stamped
    // a line for it half a second after the delivery.
    let dispute = entry(Kind::Dispute, BUYER, Some(&id), json!({ "note": "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" }));
    let stamp = json!({
        "tag": hex::encode(record_core::tags::stamp_tag(&key, &deal_digest(&id).unwrap(), 0)),
        "hash": hex::encode(record_core::tags::stamp_commitment(&key, &dispute.entry.bytes())),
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
    let other = entry(Kind::Dispute, BUYER, Some(&id), json!({ "note": "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" }));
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
    let client = record_client::Client::new(&w.url, Trust::new(keys["log"].as_str().unwrap(), &[]).unwrap());
    let send = async |by: &Agent, e: Draft| client.write(&record_client::sign(&e.entry, &by.present(&w.issuer, AUDIENCE, 5), by.access.secret_bytes()).unwrap(), e.private.as_ref(), &key).await;

    let opened = send(&buyer, proposal("f6")).await.unwrap();
    let id = opened.deal.clone();
    send(&seller, entry(Kind::Acceptance, SELLER, Some(&id), json!({}))).await.unwrap();
    // A refusal carries its rule.
    let early = send(&seller, entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" }))).await.unwrap_err();
    assert_eq!(early.rule(), Some("wrong_state"));
    send(&pay, w.approval(&pay, &id).await).await.unwrap();

    // The paymaster finds the deal in its list and reads it, checked.
    let me = pay.presentation(&w.issuer, AUDIENCE);
    assert_eq!(client.deals(&me).await.unwrap()[0].id, id);
    let view = client.deal(&me, &id, &[]).await.unwrap();
    assert_eq!((view.key, view.entries.len()), (key, 3));
    assert!(matches!(view.status(), record_core::deal::Status::Awaiting { .. }));
    assert_eq!(view.last(Kind::Approved).unwrap().n, 2);
    assert_eq!(view.entries[0].private("/price/amount"), Some(&json!("5.00")));
    assert!(view.entries.iter().all(|e| e.time_ms > 0));

    // Content goes in and comes back under its hash.
    let hash = client.put(&seller.presentation(&w.issuer, AUDIENCE), &id, b"the work".to_vec()).await.unwrap();
    assert_eq!(client.get(&me, &id, &hash).await.unwrap(), b"the work");

    // A client that trusts another log refuses what this one serves.
    let other = record_client::Client::new(&w.url, Trust::new(&record_core::keys::key("record.test/log", &[1; 32]).unwrap().verifier_key, &[]).unwrap());
    assert!(matches!(other.deal(&me, &id, &[]).await, Err(record_client::Error::Unchecked(_))));
}

/// Opens a deal and has it approved; returns its id.
async fn approved(w: &World, buyer: &Agent, seller: &Agent, pay: &Agent, salt: &str) -> String {
    let (status, opened) = w.write(buyer, &proposal(salt), Some(&rand::random())).await;
    assert_eq!(status, 200, "{opened}");
    let id = opened["deal"].as_str().unwrap().to_owned();
    assert_eq!(w.write(seller, &entry(Kind::Acceptance, SELLER, Some(&id), json!({})), None).await.0, 200);
    let (status, got) = w.write(pay, &w.approval(pay, &id).await, None).await;
    assert_eq!(status, 200, "{got}");
    id
}

#[tokio::test]
async fn anyone_reads_the_public_entries_and_checks_them_back_to_the_parties() {
    let w = World::start().await;
    let (buyer, seller, pay, judge) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]), Agent::new(JUDGE, &["record:write"]));
    let client = record_client::Client::unchecked(&w.url);
    let issuers = dulybound_identity::Issuers::pinned([(ISSUER.to_owned(), w.issuer.public_key())]);

    // A deal that was only proposed and accepted shows nowhere.
    let (_, quiet) = w.write(&buyer, &proposal("q0"), Some(&[1; 32])).await;
    w.write(&seller, &entry(Kind::Acceptance, SELLER, quiet["deal"].as_str(), json!({})), None).await;
    let none = client.public(None, 0).await.unwrap();
    assert!(none.entries.is_empty());
    assert_eq!(none.next, Some(1));

    // Approved, disputed, opened, ruled, paid: four public entries.
    let id = approved(&w, &buyer, &seller, &pay, "p1").await;
    let note = record_client::note("the work is wrong", &rand::random());
    let hash = record_core::signed::content_hash(&note);
    assert_eq!(w.write(&buyer, &entry(Kind::Dispute, BUYER, Some(&id), json!({ "note": hash })), None).await.0, 200);
    let mut opened = entry(Kind::Opened, JUDGE, Some(&id), json!({ "public": {}, "private": { "window_secs": 600 } }));
    assert_eq!(w.write(&judge, &opened, None).await.1["error"], "bad_carries");
    opened.entry.carries = w.signed(&judge, &id, &["dispute"]).await;
    assert_eq!(w.write(&judge, &opened, None).await.0, 200);
    let ruling = json!({ "public": { "outcome": "split" }, "private": { "split": { "payee": "0.50", "payer": "4.50" }, "fee": "payer", "reasoning": "sha256:abababababababababababababababababababababababababababababababab", "considered": [] } });
    // Not before the other side had its say.
    assert_eq!(w.write(&judge, &entry(Kind::Ruling, JUDGE, Some(&id), ruling.clone()), None).await.1["error"], "too_early");
    assert_eq!(w.write(&seller, &entry(Kind::Response, SELLER, Some(&id), json!({})), None).await.0, 200);
    assert_eq!(w.write(&judge, &entry(Kind::Ruling, JUDGE, Some(&id), ruling), None).await.0, 200);
    let pays = |band: &str| entry(Kind::Paid, PAY, Some(&id), json!({ "accepted": "ruled", "late": false, "value_band": band, "currency": "USD" }));
    assert_eq!(w.write(&pay, &pays("1-10"), None).await.1["error"], "wrong_band");
    assert_eq!(w.write(&pay, &pays("lt1"), None).await.0, 200);

    let page = client.public(none.next, 0).await.unwrap();
    let mut kinds = Vec::new();
    for item in &page.entries {
        let seen = record_client::witness(item, &w.trust, AUDIENCE, &issuers).await.unwrap();
        assert_eq!(seen.public.deal, id);
        kinds.push(seen.public.entry.kind);
        match seen.public.entry.kind {
            Kind::Approved => {
                // Both parties' people, from their own signatures.
                let people: Vec<_> = seen.carried.iter().map(|s| (s.actor.as_str(), s.person.as_str())).collect();
                assert_eq!(people, [(BUYER, "person@buyer.test"), (SELLER, "person@seller.test")]);
                assert_eq!(record_core::full::plain(&seen.public.carries[0], "/adjudicator"), Some(&json!(JUDGE)));
            }
            Kind::Opened => assert_eq!(seen.carried[0].actor, BUYER),
            Kind::Ruling => assert_eq!(seen.public.str("/outcome"), Some("split")),
            _ => assert_eq!(seen.public.str("/value_band"), Some("lt1")),
        }
        // No price, share or note in what is served.
        let raw = String::from_utf8(base64::prelude::BASE64_URL_SAFE_NO_PAD.decode(&item.signed.entry).unwrap()).unwrap();
        assert!(!raw.contains("5.00") && !raw.contains("4.50") && !raw.contains("wrong"), "{raw}");
        // One alone is the same.
        let alone = w.public(&format!("/{}", item.index)).await;
        assert_eq!(alone["signed"], serde_json::to_value(&item.signed).unwrap());
    }
    assert_eq!(kinds, [Kind::Approved, Kind::Opened, Kind::Ruling, Kind::Paid]);
    assert!(client.public(page.next, 0).await.unwrap().entries.is_empty());
    assert_eq!(w.public("/0").await["error"], "not_public");

    // Anything changed does not check: another issuer, another signature,
    // a carried entry swapped.
    let nobody = dulybound_identity::Issuers::pinned([(ISSUER.to_owned(), KeyPair::generate().public_key())]);
    assert!(record_client::witness(&page.entries[0], &w.trust, AUDIENCE, &nobody).await.is_err());
    let mut other = page.entries[0].clone();
    other.signed.signature = page.entries[1].signed.signature.clone();
    assert!(record_client::witness(&other, &w.trust, AUDIENCE, &issuers).await.is_err());
    let mut other = page.entries[0].clone();
    other.receipt = page.entries[1].receipt.clone();
    assert!(record_client::witness(&other, &w.trust, AUDIENCE, &issuers).await.is_err());

    // The note is the parties' and the adjudicator's, not the paymaster's.
    client.put(&buyer.presentation(&w.issuer, AUDIENCE), &id, note.clone()).await.unwrap();
    let read = client.get(&judge.presentation(&w.issuer, AUDIENCE), &id, &hash).await.unwrap();
    assert_eq!(record_client::note_text(&read).as_deref(), Some("the work is wrong"));
    assert_eq!(client.get(&pay.presentation(&w.issuer, AUDIENCE), &id, &hash).await.unwrap_err().rule(), Some("not_yours"));
}

#[tokio::test]
async fn a_presentation_read_out_of_an_entry_opens_nothing() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    approved(&w, &buyer, &seller, &pay, "r1").await;
    let item = w.public("").await["entries"][0].clone();
    let public: Signed = serde_json::from_value(item["signed"].clone()).unwrap();
    let get = async |presentation: &str| {
        let r = w.http.get(format!("{}/v1/deals", w.url)).header("authorization", format!("BrowserID {presentation}")).send().await.unwrap();
        r.json::<Value>().await.unwrap()["error"].clone()
    };
    // The paymaster's, off the public feed, and the buyer's, carried in it.
    assert_eq!(get(&public.presentation).await, "spent_presentation");
    let carried = public.entry().unwrap().carries[0].presentation.clone();
    assert_eq!(get(&carried).await, "spent_presentation");
    // The same assertion under the same signer's other papers is no better.
    let mut parts: Vec<&str> = carried.split('~').collect();
    let fresh = buyer.presentation(&w.issuer, AUDIENCE);
    let others: Vec<&str> = fresh.split('~').collect();
    (parts[0], parts[2], parts[3]) = (others[0], others[2], others[3]);
    assert_eq!(get(&parts.join("~")).await, "spent_presentation");
}

#[tokio::test]
async fn retiring_an_identity_withdraws_its_public_entries_all_at_once() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    approved(&w, &buyer, &seller, &pay, "x1").await;
    let id = approved(&w, &buyer, &seller, &pay, "x2").await;
    let before = w.public("").await;
    assert_eq!(before["entries"].as_array().unwrap().len(), 2);
    let index = before["entries"][0]["index"].as_u64().unwrap();

    let retire = async |token: &'static str, who: &str| w.http.post(format!("{}/v1/retired", w.url)).bearer_auth(token).json(&json!({ "identity": who })).send().await.unwrap();
    assert_eq!(retire("guess", "person@buyer.test").await.status(), 401);
    // A service is in both deals, but is a party to neither: every deal that
    // names it would stand still, so that has to be said.
    assert_eq!(retire("retire-token", PAY).await.json::<Value>().await.unwrap()["error"], "service");
    assert_eq!(w.write(&pay, &entry(Kind::Declined, PAY, Some(&id), json!({ "reason": "x" })), None).await.1["error"], "wrong_state");
    // A person goes with the deals of every agent acting for them.
    assert_eq!(retire("retire-token", "person@buyer.test").await.json::<Value>().await.unwrap()["deals"], 2);

    assert_eq!(w.public("").await["entries"], json!([]));
    assert_eq!(w.public(&format!("/{index}")).await["error"], "withdrawn");
    // The line and its receipt stay; the other party still has its deal.
    let receipt: Receipt = w.http.get(format!("{}/v1/receipt/{index}", w.url)).send().await.unwrap().json().await.unwrap();
    assert_eq!(w.trust.verify(&receipt).unwrap().line.kind, record_core::Kind::Public);
    assert_eq!(w.get(&seller, &format!("/v1/deals/{id}")).await.0, 200);
    // Nothing more is taken from the retired identity.
    assert_eq!(w.write(&buyer, &proposal("x3"), Some(&[2; 32])).await.1["error"], "retired");

    // It can be taken back; what the other side's retirement hides stays so.
    let undo = async |who: &str| w.http.post(format!("{}/v1/retired", w.url)).bearer_auth("retire-token").json(&json!({ "identity": who, "undo": true })).send().await.unwrap().status();
    assert_eq!(retire("retire-token", SELLER).await.status(), 200);
    assert_eq!(undo("person@buyer.test").await, 200);
    assert_eq!(w.public("").await["entries"], json!([]));
    assert_eq!(undo(SELLER).await, 200);
    assert_eq!(w.public("").await["entries"].as_array().unwrap().len(), 2);
    assert_eq!(w.write(&buyer, &proposal("x3"), Some(&[2; 32])).await.0, 200);
}

#[tokio::test]
async fn a_service_follows_every_deal_that_names_it_from_one_cursor() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let keys: Value = w.http.get(format!("{}/v1/keys", w.url)).send().await.unwrap().json().await.unwrap();
    let client = record_client::Client::new(&w.url, Trust::new(keys["log"].as_str().unwrap(), &[]).unwrap());
    let read = async |who: &Agent, after: Option<u64>, wait: u64| client.entries(&who.presentation(&w.issuer, AUDIENCE), after, wait).await.unwrap();

    assert_eq!(read(&pay, None, 0).await.next, None);
    // Many deals at once: entries written side by side, most in the same
    // second, some in the same state of the log.
    let opened = futures(12, async |i| {
        let (_, opened) = w.write(&buyer, &proposal(&format!("feed{i}")), Some(&rand::random())).await;
        let id = opened["deal"].as_str().unwrap().to_owned();
        assert_eq!(w.write(&seller, &entry(Kind::Acceptance, SELLER, Some(&id), json!({})), None).await.0, 200);
        id
    });
    // The paymaster reads while they are written, and misses none.
    let follow = async {
        let (mut seen, mut cursor) = (Vec::new(), None);
        while seen.len() < 24 {
            let page = read(&pay, cursor, 5).await;
            assert!(page.next >= cursor);
            cursor = page.next;
            seen.extend(page.entries);
        }
        (seen, cursor)
    };
    let (ids, (seen, cursor)) = tokio::join!(opened, follow);
    assert!(seen.windows(2).all(|p| p[0].read.index < p[1].read.index), "in the log's order");
    for id in &ids {
        let of: Vec<_> = seen.iter().filter(|e| e.deal == *id).map(|e| (e.read.n, e.read.entry.kind)).collect();
        assert_eq!(of, [(0, Kind::Proposal), (1, Kind::Acceptance)]);
    }
    assert!(seen[0].read.private("/price/amount").is_some());
    assert!(read(&pay, cursor, 0).await.entries.is_empty());

    // Someone in none of them sees none, and their cursor still moves on.
    let stranger = read(&Agent::new("someone@elsewhere.test", &["record:write"]), None, 0).await;
    assert!(stranger.entries.is_empty());
    assert_eq!(stranger.next, cursor);
    // A wait ends as soon as there is an entry.
    let started = std::time::Instant::now();
    let write = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        w.write(&pay, &w.approval(&pay, &ids[0]).await, None).await
    };
    let (page, written) = tokio::join!(read(&seller, cursor, 20), write);
    assert_eq!((written.0, page.entries.len(), page.entries[0].read.entry.kind), (200, 1, Kind::Approved));
    assert!(started.elapsed() < Duration::from_secs(5));
}

impl World {
    /// An entry the record had handed to the log, and stopped before it heard
    /// of its place. Returns the place.
    async fn left_in_flight(&self, by: &Agent, id: &str, key: &[u8; 32], n: u64, e: &Draft) -> u64 {
        let bytes = by.sign(&self.issuer, &e.entry).bytes();
        let new = New { signed: &bytes, person: &by.person, private: None, public: false, mark: [n as u8; 32] };
        Store::open(&self.dir.path().join("store.sqlite")).unwrap().keep(id, n, &new, None).unwrap();
        let tag = record_core::tags::entry_tag(key, &deal_digest(id).unwrap(), n);
        self.sequencer.submit(Submission { kind: record_core::Kind::Entry, time_ms: None, tag, hash: commitment(key, &bytes), check: None }).await.unwrap().index
    }

    /// A line as the gate hands it in.
    async fn stamped(&self, tag: [u8; 32]) {
        let r = self.http.post(format!("{}/v1/stamped", self.url)).bearer_auth("gate-token").json(&json!({ "tag": hex::encode(tag), "hash": hex::encode([0; 32]), "time_ms": 1 })).send().await.unwrap();
        assert!(r.status().is_success());
    }

    async fn key(&self, by: &Agent, id: &str) -> [u8; 32] {
        let (_, deal) = self.get(by, &format!("/v1/deals/{id}")).await;
        BASE64_URL_SAFE_NO_PAD.decode(deal["key"].as_str().unwrap()).unwrap().try_into().unwrap()
    }

    async fn status(&self, path: &str) -> u16 {
        self.http.get(format!("{}{path}", self.url)).send().await.unwrap().status().as_u16()
    }
}

/// AUDIT-2026-12: a gate stamps any tag it is asked to, so a stamped line can
/// carry an entry's. The entry in flight is still the one found at start-up.
#[tokio::test]
async fn an_entry_in_flight_is_told_from_a_stamped_line_with_its_tag() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "s1").await;
    let key = w.key(&seller, &id).await;
    w.stamped(record_core::tags::entry_tag(&key, &deal_digest(&id).unwrap(), 3)).await;
    let index = w.left_in_flight(&seller, &id, &key, 3, &entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" }))).await;

    let w = w.restart().await;
    let (_, deal) = w.get(&seller, &format!("/v1/deals/{id}")).await;
    assert_eq!((deal["entries"][3]["index"].as_u64(), &deal["status"]["state"]), (Some(index), &json!("review")), "{deal}");
}

/// AUDIT-2026-12: an entry in the log that does not fit its deal holds up
/// that deal only: the record starts, and feeds and other deals go on.
#[tokio::test]
async fn an_entry_that_does_not_fit_is_set_aside_at_start_up() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "s1").await;
    let key = w.key(&seller, &id).await;
    // Ended for a missed delivery, long before the delivery is due.
    w.left_in_flight(&pay, &id, &key, 3, &entry(Kind::Ended, PAY, Some(&id), json!({ "reason": "missed" }))).await;

    let w = w.restart().await;
    let before = w.public("").await["entries"].as_array().unwrap().len();
    approved(&w, &buyer, &seller, &pay, "s2").await;
    assert!(w.public("").await["entries"].as_array().unwrap().len() > before, "feeds stand still");
    // Its own deal takes nothing over it.
    assert_eq!(w.write(&seller, &entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" })), None).await.0, 503);
}

/// AUDIT-2026-12: whatever numbers a stranger asks for, the log goes on.
#[tokio::test]
async fn lines_past_any_log_are_no_lines() {
    let w = World::start().await;
    let buyer = Agent::new(BUYER, &["record:write"]);
    for (from, to) in [(1 << 63, 0), (u64::MAX, u64::MAX), (0, u64::MAX)] {
        let r = w.http.get(format!("{}/v1/lines?from={from}&to={to}", w.url)).send().await.unwrap();
        assert_eq!((r.status().as_u16(), r.bytes().await.unwrap().len()), (200, 0));
    }
    assert_eq!(w.write(&buyer, &proposal("a1"), Some(&[5; 32])).await.0, 200);
    assert_eq!(w.status("/healthz").await, 200);
}

/// AUDIT-2026-12: a record that can place no more lines says that it is not
/// well (and `main` stops, to be started again); reads still answer.
#[tokio::test]
async fn a_record_that_takes_no_more_lines_is_not_well() {
    let w = World::start().await;
    let broken = Submission { kind: record_core::Kind::Entry, time_ms: None, tag: [1; 32], hash: [2; 32], check: Some(Box::new(|_| panic!("on purpose, with the log's lock held"))) };
    assert!(w.sequencer.submit(broken).await.is_err());
    tokio::time::timeout(Duration::from_secs(5), w.sequencer.stopped()).await.unwrap();
    assert_eq!((w.status("/healthz").await, w.status("/v1/keys").await), (503, 200));
}

/// The record's own databases, from beside it: a trigger there makes one kind
/// of write fail, as a full disk does.
fn beside(w: &World, file: &str, sql: &str) {
    let db = rusqlite::Connection::open(w.dir.path().join(file)).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute_batch(sql).unwrap();
}

/// AUDIT-2026-12: the line is in the log, and the store cannot take its place
/// for a while. The record says so, and goes on by itself once it can.
#[tokio::test]
async fn an_entry_the_store_could_not_write_is_written_when_it_can() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    beside(&w, "store.sqlite", "CREATE TRIGGER full BEFORE UPDATE OF idx ON entries BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END;");
    let offer = proposal("a1");
    let (first, ()) = tokio::join!(w.write(&buyer, &offer, Some(&[5; 32])), async {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(w.status("/healthz").await, 503);
        beside(&w, "store.sqlite", "DROP TRIGGER full;");
    });
    assert_eq!(first.0, 200, "{}", first.1);
    assert_eq!(w.status("/healthz").await, 200);
    approved(&w, &buyer, &seller, &pay, "s1").await;
    let (_, feed) = w.get(&buyer, "/v1/entries").await;
    assert_eq!(feed["entries"].as_array().unwrap().len(), 4, "feeds stand still: {feed}");
}

/// AUDIT-2026-12: a refused entry the store cannot forget yet does not stay in
/// its deal's way.
#[tokio::test]
async fn a_refused_entry_is_forgotten_when_it_can_be() {
    // The offer runs out between the acceptance's coming and its place.
    let w = World::gathering(Duration::from_millis(2500)).await;
    let (buyer, seller) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]));
    let soon = chrono::Utc::now().timestamp() + 4;
    let (_, opened) = w.write(&buyer, &proposal_in("s1", |half| half["expires_at"] = json!(soon)), Some(&[5; 32])).await;
    let id = opened["deal"].as_str().unwrap().to_owned();
    beside(&w, "store.sqlite", "CREATE TRIGGER full BEFORE DELETE ON entries BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END;");
    let late = entry(Kind::Acceptance, SELLER, Some(&id), json!({}));
    let pending = || Store::open(&w.dir.path().join("store.sqlite")).unwrap().pending().unwrap().len();
    let (refused, ()) = tokio::join!(w.write(&seller, &late, None), async {
        tokio::time::sleep(Duration::from_millis(3000)).await;
        assert_eq!((w.status("/healthz").await, pending()), (503, 1));
        beside(&w, "store.sqlite", "DROP TRIGGER full;");
    });
    assert_eq!((refused.0, &refused.1["error"]), (409, &json!("expired")));
    assert_eq!((w.status("/healthz").await, pending()), (200, 0));
}

/// AUDIT-2026-12: a writer who hangs up half way holds up neither the deal
/// nor anyone's feed.
#[tokio::test]
async fn a_writer_who_hangs_up_leaves_nothing_half_done() {
    let w = World::gathering(Duration::from_millis(300)).await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "s1").await;
    let hung_up = |by: &Agent, e: Draft| {
        let signed = by.sign(&w.issuer, &e.entry);
        w.http.post(format!("{}/v1/entries", w.url)).json(&signed).timeout(Duration::from_millis(150)).send()
    };
    assert!(hung_up(&seller, entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" }))).await.is_err());
    tokio::time::sleep(Duration::from_millis(900)).await;
    let (_, deal) = w.get(&buyer, &format!("/v1/deals/{id}")).await;
    assert_eq!((deal["entries"].as_array().unwrap().len(), &deal["status"]["state"]), (4, &json!("review")), "{deal}");
    assert_eq!(w.write(&buyer, &entry(Kind::Acknowledgement, BUYER, Some(&id), json!({})), None).await.0, 200);
    assert_eq!(w.get(&buyer, "/v1/entries").await.1["entries"].as_array().unwrap().len(), 5);
}

/// AUDIT-2026-12: a state whose file cannot be written is not published, its
/// writer learns the place, and it goes out by itself once it can be.
#[tokio::test]
async fn a_state_that_could_not_be_written_is_written_when_it_can() {
    let w = World::start().await;
    let buyer = Agent::new(BUYER, &["record:write"]);
    let public = w.dir.path().join("public");
    std::fs::create_dir(public.join("checkpoint.tmp")).unwrap();
    let started = std::time::Instant::now();
    let (status, got) = w.write(&buyer, &proposal("a1"), Some(&[5; 32])).await;
    assert_eq!((status, got["index"].as_u64(), got["receipt"].is_null()), (200, Some(0), true), "{got}");
    assert!(started.elapsed() < Duration::from_secs(3));
    std::fs::remove_dir(public.join("checkpoint.tmp")).unwrap();
    // Nobody else writes.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(w.status("/v1/receipt/0").await, 200);
    assert!(public.join("checkpoint").is_file());
}

/// AUDIT-2026-12: a countersigner that hangs costs receipts, not places: an
/// entry's time stays the time it came. (After a start it must say once how
/// far it signed: record-gate/tests/restore.rs.)
#[tokio::test]
async fn a_countersigner_that_hangs_does_not_hold_up_places() {
    let hangs = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", hangs.local_addr().unwrap());
    // It says that it signed nothing yet, and nothing more after that.
    let asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let answers = Router::new().fallback(move || {
        let first = !asked.swap(true, std::sync::atomic::Ordering::SeqCst);
        async move {
            if !first {
                std::future::pending::<()>().await;
            }
            (axum::http::StatusCode::CONFLICT, "0\n")
        }
    });
    tokio::spawn(async move { axum::serve(hangs, answers).await.unwrap() });
    let witness = Witness::new(&url, &key("witness.test/w", &[2; 32]).unwrap().verifier_key).unwrap();
    let w = World::with(tempfile::tempdir().unwrap(), KeyPair::generate(), Duration::from_millis(10), vec![witness]).await;
    let buyer = Agent::new(BUYER, &["record:write"]);
    let answers = futures(6, async |i| {
        tokio::time::sleep(Duration::from_millis(700 * i as u64)).await;
        let (sent, started) = (chrono::Utc::now().timestamp_millis() as u64, std::time::Instant::now());
        let (status, got) = w.write(&buyer, &proposal(&format!("h{i}")), Some(&[i as u8; 32])).await;
        assert_eq!((status, got["receipt"].is_null()), (200, true), "{got}");
        (got["time_ms"].as_u64().unwrap() - sent, started.elapsed())
    })
    .await;
    assert!(answers.iter().all(|(late_ms, waited)| *late_ms < 1000 && *waited < Duration::from_secs(8)), "{answers:?}");
}

/// Runs `f` for 0 to `n` side by side.
async fn futures<T>(n: usize, f: impl AsyncFn(usize) -> T) -> Vec<T> {
    use std::future::Future;
    let mut running: Vec<_> = (0..n).map(|i| Some(Box::pin(f(i)))).collect();
    let mut done: Vec<Option<T>> = (0..n).map(|_| None).collect();
    std::future::poll_fn(|cx| {
        for (slot, out) in running.iter_mut().zip(&mut done) {
            if let Some(r) = slot {
                if let std::task::Poll::Ready(v) = r.as_mut().poll(cx) {
                    (*out, *slot) = (Some(v), None);
                }
            }
        }
        if done.iter().all(Option::is_some) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
    })
    .await;
    done.into_iter().flatten().collect()
}

/// AUDIT-2026-12: whoever has no part in a deal is told there is none, at
/// once, and takes none of its parties' time, however many entries they send.
#[tokio::test]
async fn a_stranger_does_not_hold_up_a_deal() {
    let w = World::gathering(Duration::from_millis(250)).await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "s1").await;
    let stranger = Agent::new("someone@elsewhere.test", &["record:write"]);
    let junk = |n: usize| entry(Kind::Delivery, stranger.name, Some(&id), json!({ "commitment": format!("sha256:{n:064x}") }));
    let delivery = entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" }));
    let (refused, took) = tokio::join!(futures(30, async |n| w.write(&stranger, &junk(n), None).await), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = std::time::Instant::now();
        assert_eq!(w.write(&seller, &delivery, None).await.0, 200);
        started.elapsed()
    });
    assert!(refused.iter().all(|(status, r)| *status == 404 && r["error"] == "no_deal"), "{refused:?}");
    assert!(took < Duration::from_secs(2), "{took:?}");
}

/// AUDIT-2026-12: nor does a party that floods it: a few of its entries wait
/// for their turn, the rest are told to come back.
#[tokio::test]
async fn a_party_has_only_so_many_entries_waiting() {
    let w = World::gathering(Duration::from_millis(250)).await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "s1").await;
    let handed = futures(12, async |n| w.write(&buyer, &entry(Kind::Handoff, BUYER, Some(&id), json!({ "commitment": format!("sha256:{n:064x}") })), None).await).await;
    let count = |s: u16| handed.iter().filter(|(status, _)| *status == s).count();
    assert!(count(200) >= 4 && count(429) >= 1 && count(200) + count(429) == 12, "{handed:?}");
    // Its place is given back.
    assert_eq!(w.write(&buyer, &entry(Kind::Handoff, BUYER, Some(&id), json!({ "commitment": "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" })), None).await.0, 200);
}

/// AUDIT-2026-12: reading a deal changes nothing in the store, so it cannot
/// put back a state from before an entry that was taken meanwhile.
#[tokio::test]
async fn a_read_shows_a_stamped_line_and_writes_nothing() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "s1").await;
    let key = w.key(&seller, &id).await;
    w.stamped(record_core::tags::stamp_tag(&key, &deal_digest(&id).unwrap(), 0)).await;
    let kept = || Store::open(&w.dir.path().join("store.sqlite")).unwrap().deal(&id).unwrap().unwrap().1.unwrap().holds.len();
    let (_, deal) = w.get(&seller, &format!("/v1/deals/{id}")).await;
    assert_eq!((deal["deal"]["holds"].as_array().unwrap().len(), kept()), (1, 0));
    // The work is still due, whatever was stamped.
    assert_eq!(deal["status"]["state"], "awaiting", "{deal}");
    assert_eq!(w.write(&seller, &entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" })), None).await.0, 200);
    assert_eq!(kept(), 1);
}

/// AUDIT-2026-12: a dispute that was stamped and then overtaken is still a
/// dispute that fits.
#[tokio::test]
async fn a_stamped_dispute_the_deal_has_overtaken_counts_from_when_it_comes() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "s1").await;
    let key = w.key(&seller, &id).await;
    let dispute = entry(Kind::Dispute, BUYER, Some(&id), json!({ "note": "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" }));
    let stamp = json!({ "tag": hex::encode(record_core::tags::stamp_tag(&key, &deal_digest(&id).unwrap(), 0)), "hash": hex::encode(record_core::tags::stamp_commitment(&key, &dispute.entry.bytes())), "time_ms": chrono::Utc::now().timestamp_millis() });
    assert!(w.http.post(format!("{}/v1/stamped", w.url)).bearer_auth("gate-token").json(&stamp).send().await.unwrap().status().is_success());
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(w.write(&seller, &entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" })), None).await.0, 200);
    let (status, got) = w.write(&buyer, &dispute, None).await;
    assert_eq!((status, &got["status"]["state"]), (200, &json!("disputed")), "{got}");
    // It has its place after a restart too.
    let w = w.restart().await;
    assert_eq!(w.get(&seller, &format!("/v1/deals/{id}")).await.1["deal"]["phase"]["at_ms"], got["time_ms"]);
}

/// AUDIT-2026-12: after an outage the paymaster may be quicker than the gate.
/// No deadline counts as passed until the gate has handed in what it stamped
/// before it, nor after a restart until the gate has said so again.
#[tokio::test]
async fn a_missed_deadline_waits_for_what_the_gate_stamped() {
    let w = World::gated().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let open = async |salt: &str| {
        let (_, opened) = w.write(&buyer, &proposal_in(salt, |half| half["schedule"]["deliver_secs"] = json!(1)), Some(&[5; 32])).await;
        let id = opened["deal"].as_str().unwrap().to_owned();
        assert_eq!(w.write(&seller, &entry(Kind::Acceptance, SELLER, Some(&id), json!({})), None).await.0, 200);
        let (_, a) = w.write(&pay, &w.approval(&pay, &id).await, None).await;
        (id, a["time_ms"].as_u64().unwrap() + 1000)
    };
    let hand = async |lines: Value, until: u64| {
        let r = w.http.post(format!("{}/v1/stamped", w.url)).bearer_auth("gate-token").json(&json!({ "lines": lines, "until_ms": until })).send().await.unwrap();
        r.json::<Value>().await.unwrap()["not_placed"].clone()
    };
    let end = async |id: &str| w.write(&pay, &entry(Kind::Ended, PAY, Some(id), json!({ "reason": "missed" })), None).await;
    let ((stamped, deadline), (quiet, later)) = (open("s1").await, open("s2").await);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    for until in [None, Some(deadline)] {
        if let Some(until) = until {
            hand(json!([]), until).await;
        }
        let (status, no) = end(&stamped).await;
        assert_eq!((status, &no["error"]), (409, &json!("held")), "{until:?}: {no}");
    }
    // The buyer's stamp comes in with the gate's word.
    let dispute = entry(Kind::Dispute, BUYER, Some(&stamped), json!({ "note": "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" }));
    let line = json!({ "tag": hex::encode(record_core::tags::stamp_tag(&[5; 32], &deal_digest(&stamped).unwrap(), 0)), "hash": hex::encode(record_core::tags::stamp_commitment(&[5; 32], &dispute.entry.bytes())), "time_ms": deadline - 700 });
    assert_eq!(hand(json!([line]), later + 1).await, 0);
    assert_eq!(end(&stamped).await.1["error"], "held");
    // A pause might still have moved the other deadline until a state is
    // countersigned after it: that is asked for at once.
    let mut ended = end(&quiet).await;
    for _ in 0..30 {
        if ended.1["error"] != "held" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        ended = end(&quiet).await;
    }
    assert_eq!(ended.0, 200, "{}", ended.1);
    assert_eq!(w.write(&buyer, &dispute, None).await.0, 200);
}

/// AUDIT-2026-12: an entry counts once, whatever certificates are put around
/// its assertion.
#[tokio::test]
async fn an_entry_under_other_papers_is_the_same_entry() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "s1").await;
    let first = buyer.sign(&w.issuer, &entry(Kind::Handoff, BUYER, Some(&id), json!({ "commitment": "sha256:abababababababababababababababababababababababababababababababab" })).entry);
    // Papers made a second later are other papers.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let later = buyer.present(&w.issuer, AUDIENCE, 5);
    let (a, b): (Vec<&str>, Vec<&str>) = (first.presentation.split('~').collect(), later.split('~').collect());
    let again = Signed { presentation: [b[0], a[1], b[2], b[3]].join("~"), ..first.clone() };
    assert_ne!(again.presentation, first.presentation);
    let send = async |s: &Signed| w.http.post(format!("{}/v1/entries", w.url)).json(s).send().await.unwrap();
    assert_eq!(send(&first).await.status(), 200);
    assert_eq!(send(&again).await.json::<Value>().await.unwrap()["error"], "repeated");
}

/// AUDIT-2026-12: offers from strangers do not push a person's own deals off
/// their list.
#[test]
fn offers_do_not_push_out_a_persons_deals() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join("store.sqlite")).unwrap();
    let put = |store: &mut Store, id: &str, p: &Draft, accepted: bool, at: u64| {
        let of = |d: &Draft| record_core::full::Full::open(&Signed { entry: BASE64_URL_SAFE_NO_PAD.encode(d.entry.bytes()), presentation: "p".into(), signature: "s".into() }, d.private.clone()).unwrap();
        let mut deal = record_core::deal::Deal::open(&of(p), at).unwrap();
        if accepted {
            deal.apply(&of(&entry(Kind::Acceptance, SELLER, Some(id), json!({}))), at).unwrap();
        }
        store.keep(id, 0, &New { signed: b"{}", person: "someone", private: None, public: false, mark: [0; 32] }, Some(&[1; 32])).unwrap();
        store.placed(id, 0, at, at, &deal, &[BUYER, SELLER], (BUYER, "person@buyer.test")).unwrap();
    };
    put(&mut store, "mine", &proposal("a"), true, 1);
    for n in 0..5 {
        put(&mut store, &format!("offer{n}"), &proposal("b"), false, 10 + n);
    }
    let ids = |who: &str| store.deals_of(Caller { actor: who, person: who }, Most { under_way: 3, others: 3 }, 0).unwrap().0.into_iter().map(|l| l.deal).collect::<Vec<_>>();
    assert_eq!(ids(SELLER), ["offer4", "offer3", "offer2", "mine"]);
    // To the one who made them they are deals of their own.
    assert_eq!(ids(BUYER), ["offer4", "offer3", "offer2"]);
}

/// AUDIT-2026-12: the seller, who has the deal's key too, has the buyer's
/// place stamped first, for nothing. Hers counts all the same, from its time.
#[tokio::test]
async fn the_other_partys_stamp_does_not_take_a_disputes_place() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "s1").await;
    let key = w.key(&seller, &id).await;
    let dispute = entry(Kind::Dispute, BUYER, Some(&id), json!({ "note": "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" }));
    let tag = |n| hex::encode(record_core::tags::stamp_tag(&key, &deal_digest(&id).unwrap(), n));
    let hash = hex::encode(record_core::tags::stamp_commitment(&key, &dispute.entry.bytes()));
    let at = chrono::Utc::now().timestamp_millis();
    for (n, hash, time_ms) in [(0, hex::encode([0; 32]), at), (0, hash, at + 1), (2, hex::encode([1; 32]), at + 2)] {
        assert!(w.http.post(format!("{}/v1/stamped", w.url)).bearer_auth("gate-token").json(&json!({ "tag": tag(n), "hash": hash, "time_ms": time_ms })).send().await.unwrap().status().is_success());
    }
    // The third used the tag after the two it knew of.
    let holds = || async { w.get(&buyer, &format!("/v1/deals/{id}")).await.1["deal"]["holds"].as_array().unwrap().len() };
    assert_eq!((holds().await, holds().await), (3, 3));
    let (status, got) = w.write(&buyer, &dispute, None).await;
    assert_eq!((status, &got["status"]["state"]), (200, &json!("disputed")), "{got}");
    assert_eq!(w.get(&buyer, &format!("/v1/deals/{id}")).await.1["deal"]["phase"]["at_ms"], at + 1);
}

/// AUDIT-2026-12: an entry with its place in the log is never changed or
/// dropped: the store itself refuses.
#[tokio::test]
async fn a_placed_entry_stays_as_it_is() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "s1").await;
    let db = rusqlite::Connection::open(w.dir.path().join("store.sqlite")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    for sql in ["DELETE FROM entries", "UPDATE entries SET signed = x'00'", "UPDATE entries SET private = '{}'", "UPDATE entries SET person = 'x'", "UPDATE entries SET n = n + 10", "UPDATE entries SET idx = idx + 1", "UPDATE entries SET time_ms = 0"] {
        assert!(db.execute_batch(sql).is_err(), "{sql}");
    }
    assert_eq!(w.get(&buyer, &format!("/v1/deals/{id}")).await.1["entries"].as_array().unwrap().len(), 3);
}

/// While nothing was countersigned nobody could rely on the log: a delivery
/// is due later by that, and is not missed before.
#[tokio::test]
async fn a_pause_gives_a_late_delivery_its_time_back() {
    let w = World::gated().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let (_, opened) = w.write(&buyer, &proposal_in("s1", |half| half["schedule"]["deliver_secs"] = json!(2)), Some(&[5; 32])).await;
    let id = opened["deal"].as_str().unwrap().to_owned();
    assert_eq!(w.write(&seller, &entry(Kind::Acceptance, SELLER, Some(&id), json!({})), None).await.0, 200);
    let (_, a) = w.write(&pay, &w.approval(&pay, &id).await, None).await;
    let since = a["time_ms"].as_u64().unwrap();
    let delivery = entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" }));
    tokio::time::sleep(Duration::from_millis(2300)).await;
    assert_eq!(w.write(&seller, &delivery, None).await.1["error"], "too_late");

    let pause = w.sequencer.with(|l| l.pause(since + 100, since + 2200, 1000)).unwrap().unwrap();
    // A second one of the same while says nothing new.
    assert_eq!(w.sequencer.with(|l| l.pause(since + 100, since + 2200, 1000)).unwrap(), None);
    w.sequencer.beat_soon();
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.sequencer.note_stamps_until(u64::MAX);
    let shown = w.http.get(format!("{}/v1/pauses", w.url)).send().await.unwrap().json::<Value>().await.unwrap();
    assert_eq!(shown["pauses"][0]["start_ms"], since + 100);
    let receipt = serde_json::from_value(shown["pauses"][0]["receipt"].clone()).unwrap();
    assert_eq!(w.trust.verify(&receipt).unwrap().line.pause(), Some(pause));
    assert_eq!(w.write(&pay, &entry(Kind::Ended, PAY, Some(&id), json!({ "reason": "missed" })), None).await.1["error"], "too_early");
    assert_eq!(w.get(&buyer, &format!("/v1/deals/{id}")).await.1["status"]["deliver_by_ms"], since + 2000 + (pause.end_ms - pause.start_ms));
    assert_eq!(w.write(&seller, &delivery, None).await.0, 200);
}

/// The deal's content, put or read by `who`; the status.
async fn content(w: &World, method: reqwest::Method, who: &Agent, id: &str, bytes: &[u8]) -> u16 {
    let at = format!("{}/v1/deals/{id}/content/{}", w.url, record_core::signed::content_hash(bytes));
    w.http.request(method, at).header("authorization", format!("BrowserID {}", who.presentation(&w.issuer, AUDIENCE))).body(bytes.to_vec()).send().await.unwrap().status().as_u16()
}

#[tokio::test]
async fn notes_are_read_by_the_two_sides_and_the_adjudicator_that_is_there_now() {
    use reqwest::Method;
    let w = World::start().await;
    let write = |n: &'static str| Agent::new(n, &["record:write"]);
    let (buyer, seller, pay, judge) = (write(BUYER), write(SELLER), write(PAY), write(JUDGE));
    let id = approved(&w, &buyer, &seller, &pay, "n1").await;
    let note = b"between us";
    assert_eq!(content(&w, Method::PUT, &buyer, &id, note).await, 200);
    let dispute = entry(Kind::Dispute, BUYER, Some(&id), json!({ "note": record_core::signed::content_hash(note) }));
    assert_eq!(w.write(&buyer, &dispute, None).await.0, 200);
    // An agent the paymaster has read for it is no better than the paymaster.
    let helper = Agent { person: PAY.into(), ..Agent::new("helper@pay.test", &["record:read"]) };
    let own = Agent { person: "person@buyer.test".into(), ..Agent::new("other@buyer.test", &["record:read"]) };
    let mut may = Vec::new();
    for who in [&pay, &helper, &own, &judge] {
        may.push(content(&w, Method::GET, who, &id, note).await);
    }
    assert_eq!(may, [403, 403, 200, 200]);

    // Both parties take another adjudicator: the first reads up to there.
    for by in [&buyer, &seller] {
        assert_eq!(w.write(by, &entry(Kind::ReplaceAdjudicator, by.name, Some(&id), json!({ "adjudicator": "new@judge.test" })), None).await.0, 200);
    }
    assert_eq!(w.write(&pay, &entry(Kind::Adjudicator, PAY, Some(&id), json!({ "from": JUDGE, "to": "new@judge.test" })), None).await.0, 200);
    let answer = b"written after the change";
    assert_eq!(content(&w, Method::PUT, &seller, &id, answer).await, 200);
    assert_eq!(w.write(&seller, &entry(Kind::Response, SELLER, Some(&id), json!({ "note": record_core::signed::content_hash(answer) })), None).await.0, 200);
    assert_eq!((content(&w, Method::GET, &judge, &id, answer).await, content(&w, Method::GET, &judge, &id, note).await), (403, 403));
    let kinds = |v: &Value| v["entries"].as_array().unwrap().len();
    let old = w.get(&judge, &format!("/v1/deals/{id}")).await.1;
    assert_eq!((kinds(&old), old["deal"]["entries"].clone(), old["deal"]["answered"].clone()), (7, json!(7), Value::Null));
    assert_eq!(kinds(&w.get(&judge, "/v1/entries").await.1), 7);
    let new = write("new@judge.test");
    assert_eq!(kinds(&w.get(&new, &format!("/v1/deals/{id}")).await.1), 8);
    assert_eq!(content(&w, Method::GET, &new, &id, answer).await, 200);
}

#[tokio::test]
async fn nobody_judges_the_person_they_act_for() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "j1").await;
    let dispute = entry(Kind::Dispute, BUYER, Some(&id), json!({}));
    assert_eq!(w.write(&buyer, &dispute, None).await.0, 200);
    let friend = Agent { person: "person@buyer.test".into(), ..Agent::new(JUDGE, &["record:write"]) };
    let mut opened = entry(Kind::Opened, JUDGE, Some(&id), json!({ "public": {}, "private": { "window_secs": 600 } }));
    opened.entry.carries = w.signed(&friend, &id, &["dispute"]).await;
    assert_eq!(w.write(&friend, &opened, None).await.1["error"], "not_independent");
    assert_eq!(w.write(&Agent::new(JUDGE, &["record:write"]), &opened, None).await.0, 200);
}

fn hash_of(n: u8) -> String {
    record_core::signed::content_hash(&[n])
}

/// What one person puts there has bounds: before the deal is accepted room
/// for its terms, after it more, and one in all.
#[tokio::test]
async fn content_has_its_bounds() {
    let mib = 1024 * 1024;
    let w = World::limited(Limits { deal_pieces: 8, deal_bytes: 5 * mib, person_bytes: 7 * mib, ..Limits::default() }).await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let (_, opened) = w.write(&buyer, &proposal("offer"), Some(&[1; 32])).await;
    let offer = opened["deal"].as_str().unwrap().to_owned();
    let piece = |n: u8| vec![n; mib as usize];
    for n in 0..3 {
        assert_eq!(w.put(&buyer, &offer, &piece(n)).await.0, 200);
    }
    let (status, no) = w.put(&buyer, &offer, &piece(3)).await;
    assert_eq!((status, no["error"].as_str()), (409, Some("too_much")), "{no}");
    // What is there already may be put again; the other side has its own room.
    assert_eq!(w.put(&buyer, &offer, &piece(1)).await.0, 200);
    assert_eq!(w.put(&seller, &offer, &piece(4)).await.0, 200);

    let deal = approved(&w, &buyer, &seller, &pay, "s1").await;
    let mut taken = 0;
    for n in 10..16 {
        taken += u32::from(w.put(&buyer, &deal, &piece(n)).await.0 == 200);
    }
    assert_eq!(taken, 4, "seven in all, three of them in the offer");
    for n in 0..8u8 {
        assert_eq!(w.put(&seller, &deal, &[n]).await.0, 200);
    }
    assert_eq!(w.put(&seller, &deal, &[8]).await.0, 409, "eight pieces");
}

#[tokio::test]
async fn an_entry_and_a_deal_have_their_bounds() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "s1").await;
    let hand = |by: &Agent, n: u8, more: usize| entry(Kind::Handoff, by.name, Some(&id), json!({ "commitment": hash_of(n), "manifest": "x".repeat(more) }));
    assert_eq!(w.write(&buyer, &hand(&buyer, 0, 20_000), None).await.1["error"], "bad_entry");
    let (_, no) = w.write(&buyer, &proposal_in("long", |half| half["more"] = json!("x".repeat(70_000))), Some(&[2; 32])).await;
    assert_eq!(no["error"], "bad_entry", "{no}");
    let mut papers = serde_json::to_value(buyer.sign(&w.issuer, &hand(&buyer, 0, 0).entry)).unwrap();
    papers["presentation"] = json!("x".repeat(70_000));
    let r = w.http.post(format!("{}/v1/entries", w.url)).json(&papers).send().await.unwrap();
    assert_eq!(r.json::<Value>().await.unwrap()["error"], "bad_entry");

    for n in 0..20 {
        assert_eq!(w.write(&seller, &hand(&seller, n, 0), None).await.0, 200);
    }
    assert_eq!(w.write(&seller, &hand(&seller, 20, 0), None).await.1["error"], "no_more");
    // Neither the other side nor any step of the deal is held up by it.
    assert_eq!(w.write(&buyer, &hand(&buyer, 0, 0), None).await.0, 200);
    let (status, got) = w.write(&seller, &entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": hash_of(1) })), None).await;
    assert_eq!((status, &got["status"]["state"]), (200, &json!("review")), "{got}");
    assert_eq!(w.write(&buyer, &entry(Kind::Dispute, BUYER, Some(&id), json!({ "note": hash_of(2) })), None).await.0, 200);
    assert_eq!(w.write(&seller, &entry(Kind::Response, SELLER, Some(&id), json!({ "note": hash_of(3) })), None).await.0, 200);
}

#[tokio::test]
async fn one_person_makes_so_many_offers() {
    let w = World::limited(Limits { offers_per_day: 5, offers_standing: 3, offers_to_one: 2, ..Limits::default() }).await;
    let buyer = Agent::new(BUYER, &["record:write"]);
    let to = |salt: &str, who: &str| {
        let mut p = proposal(salt);
        p.entry.body["public"]["parties"]["acceptor"] = json!(who);
        p.entry.body["public"]["roles"]["payee"] = json!(who);
        p
    };
    let mut made = Vec::new();
    let other = "other-agent@other.test";
    for (salt, who, rule) in [("a", SELLER, None), ("b", SELLER, None), ("c", SELLER, Some("with seller-agent")), ("d", other, None), ("e", other, Some("offers standing, "))] {
        let (status, got) = w.write(&buyer, &to(salt, who), Some(&[1; 32])).await;
        match rule {
            None => made.push(got["deal"].as_str().unwrap().to_owned()),
            Some(why) => assert!(status == 409 && got["error"] == "too_many_offers" && got["detail"].as_str().unwrap().contains(why), "{got}"),
        }
    }
    // One taken back makes room, until the day's are used up.
    for (n, id) in made.iter().take(3).enumerate() {
        assert_eq!(w.write(&buyer, &entry(Kind::Withdrawal, BUYER, Some(id), json!({})), None).await.0, 200);
        let (status, got) = w.write(&buyer, &to(&format!("again{n}"), &format!("third{n}@other.test")), Some(&[1; 32])).await;
        assert_eq!(status == 200, n < 2, "{got}");
        if n == 2 {
            assert!(got["detail"].as_str().unwrap().contains("within a day"), "{got}");
        }
    }
}

/// With the disk nearly full nothing new begins, and what is under way goes on.
#[tokio::test]
async fn a_full_disk_leaves_room_for_deals_under_way() {
    let w = World::start().await;
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    let id = approved(&w, &buyer, &seller, &pay, "s1").await;
    let World { dir, issuer, .. } = w;
    let at = dir.path().to_owned();
    let w = World::built(dir, issuer, Duration::from_millis(10), Vec::new(), move |d| d.with_limits(Limits { free_bytes: u64::MAX, ..Limits::default() }, &at)).await;
    let (status, no) = w.write(&buyer, &proposal("new"), Some(&[1; 32])).await;
    assert_eq!((status, no["error"].as_str()), (507, Some("full")), "{no}");
    assert_eq!(w.put(&seller, &id, b"work").await.0, 507);
    assert_eq!(w.write(&seller, &entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": hash_of(1) })), None).await.0, 200);
}

/// A deal that waits for something is on its parties' list, however many
/// have ended since; and a list that was cut says so.
#[test]
fn old_deals_do_not_push_out_one_under_way() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join("store.sqlite")).unwrap();
    let of = |d: &Draft| record_core::full::Full::open(&Signed { entry: BASE64_URL_SAFE_NO_PAD.encode(d.entry.bytes()), presentation: "p".into(), signature: "s".into() }, d.private.clone()).unwrap();
    for (n, over) in [false, true, true, true].into_iter().enumerate() {
        let id = format!("deal{n}");
        let mut deal = record_core::deal::Deal::open(&of(&proposal(&id)), 1).unwrap();
        let next = if over { entry(Kind::Withdrawal, BUYER, Some(&id), json!({})) } else { entry(Kind::Acceptance, SELLER, Some(&id), json!({})) };
        deal.apply(&of(&next), 1).unwrap();
        store.keep(&id, 0, &New { signed: b"{}", person: "someone", private: None, public: false, mark: [0; 32] }, Some(&[1; 32])).unwrap();
        store.placed(&id, 0, n as u64, n as u64, &deal, &[BUYER, SELLER], (BUYER, "person@buyer.test")).unwrap();
    }
    let ids = |others| {
        let (found, more) = store.deals_of(Caller { actor: SELLER, person: SELLER }, Most { under_way: 1, others }, 1).unwrap();
        (found.into_iter().map(|l| l.deal).collect::<Vec<_>>(), more)
    };
    assert_eq!(ids(2), (vec!["deal3".into(), "deal2".into(), "deal0".into()], true));
    assert!(!ids(3).1);
}

/// Feeds come in pages of bounded weight, and nothing is lost between them;
/// strangers who read and wait hold up neither each other nor a write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_who_read_hold_nobody_up() {
    let w = Arc::new(World::limited(Limits { open_waits: 3, offers_to_one: 1000, ..Limits::default() }).await);
    let (buyer, seller, pay) = (Agent::new(BUYER, &["record:write"]), Agent::new(SELLER, &["record:write"]), Agent::new(PAY, &["record:write"]));
    for n in 0..40 {
        approved(&w, &buyer, &seller, &pay, &format!("p{n}")).await;
    }
    let mut pages = Vec::new();
    let mut after = String::new();
    loop {
        let r = w.http.get(format!("{}/v1/public{after}", w.url)).send().await.unwrap().bytes().await.unwrap();
        let page: Value = serde_json::from_slice(&r).unwrap();
        let n = page["entries"].as_array().unwrap().len();
        if n == 0 {
            break;
        }
        assert!(r.len() < 1_600_000, "{} bytes", r.len());
        pages.push(n);
        after = format!("?after={}", page["next"]);
    }
    assert!(pages.iter().sum::<usize>() == 40 && pages.len() > 1, "{pages:?}");

    let time = async |salt: String| {
        let started = std::time::Instant::now();
        assert_eq!(w.write(&buyer, &proposal(&salt), Some(&[1; 32])).await.0, 200);
        started.elapsed()
    };
    let quiet = time("quiet".into()).await.max(time("quiet2".into()).await);
    let mut strangers = tokio::task::JoinSet::new();
    for n in 0..64 {
        let w = w.clone();
        strangers.spawn(async move {
            loop {
                let _ = w.http.get(format!("{}/v1/public", w.url)).header("x-forwarded-for", format!("10.0.0.{}", n % 16)).send().await.unwrap().bytes().await;
            }
        });
    }
    // Of ten that wait, three listen; the others are answered when their time is up.
    let started = std::time::Instant::now();
    let mut waiting = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let (w, after) = (w.clone(), after.clone());
        waiting.spawn(async move { w.public(&format!("{after}&wait=3")).await["entries"].as_array().unwrap().len() });
    }
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let mut busy = Vec::new();
    for n in 0..5 {
        busy.push(time(format!("busy{n}")).await);
    }
    busy.sort();
    strangers.abort_all();
    println!("a write took {quiet:?} alone, {busy:?} among 64 readers");
    assert!(busy[2] < quiet * 10 + Duration::from_millis(300), "{quiet:?} alone, {busy:?} among readers");
    assert_eq!(waiting.join_all().await.into_iter().sum::<usize>(), 0);
    assert!(started.elapsed() < Duration::from_secs(12));
}

/// A grant allows what it says, also one from a person to their own address:
/// an agent that acts under it with leave to read signs nothing.
#[tokio::test]
async fn a_grant_to_read_does_not_write_even_for_the_person_themself() {
    let w = World::start().await;
    let mut me = Agent::new(BUYER, &["record:read"]);
    me.person = BUYER.into();
    let got = w.write(&me, &proposal("i4"), Some(&[4; 32])).await;
    assert_eq!((got.0, got.1["error"].as_str()), (403, Some("no_scope")), "{got:?}");
}

/// Of a deal nobody published, whoever has its id is not told who is in it.
#[tokio::test]
async fn refusals_do_not_name_the_parties_of_a_private_deal() {
    let w = World::start().await;
    let buyer = Agent::new(BUYER, &["record:write"]);
    let me = "someone@elsewhere.test";
    let stranger = Agent::new(me, &["record:write"]);
    let (_, opened) = w.write(&buyer, &proposal("a"), Some(&[1; 32])).await;
    let id = opened["deal"].as_str().unwrap().to_owned();
    assert_eq!(w.get(&stranger, &format!("/v1/deals/{id}")).await.0, 404);
    assert_eq!(w.public("").await["entries"], json!([]));

    let mut told = Vec::new();
    let mut ask = async |kind, body| {
        let (status, got) = w.write(&stranger, &entry(kind, me, Some(&id), body), None).await;
        told.push(got.to_string());
    };
    ask(Kind::Acceptance, json!({})).await;
    ask(Kind::Withdrawal, json!({})).await;
    ask(Kind::Declined, json!({ "reason": "x" })).await;
    ask(Kind::Dispute, json!({ "note": format!("sha256:{}", "00".repeat(32)) })).await;
    let missing = w.write(&stranger, &entry(Kind::Acceptance, me, Some("agr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), json!({})), None).await;
    assert_eq!(missing.0, 404);
    let named: Vec<&str> = [BUYER, SELLER, PAY, JUDGE].into_iter().filter(|who| told.iter().any(|t| t.contains(who))).collect();
    assert!(named.is_empty(), "a stranger was told of {named:?}");
}

/// Of a public deal, a stranger is not told of the steps that are private:
/// delivered or not, disputed or not and by whom.
#[tokio::test]
async fn refusals_do_not_tell_a_stranger_the_private_state() {
    let w = World::start().await;
    let of = |name| Agent::new(name, &["record:write"]);
    let (buyer, seller, pay) = (of(BUYER), of(SELLER), of(PAY));
    let me = "someone@elsewhere.test";
    let stranger = Agent::new(me, &["record:write"]);
    let id = approved(&w, &buyer, &seller, &pay, "a").await;
    let ask = async || {
        let mut out = Vec::new();
        for (kind, body) in [
            (Kind::Response, json!({ "note": format!("sha256:{}", "00".repeat(32)) })),
            (Kind::Acknowledgement, json!({})),
            (Kind::Delivery, json!({ "commitment": format!("sha256:{}", "00".repeat(32)) })),
            (Kind::Silence, json!({})),
            (Kind::Ended, json!({ "reason": "missed" })),
            (Kind::Proposal, json!({ "public": {}, "private": {} })),
        ] {
            let (status, got) = w.write(&stranger, &entry(kind, me, Some(&id), body), None).await;
            out.push(format!("{kind:?}: {status} {got}"));
        }
        out
    };
    let mut seen = vec![ask().await];
    assert_eq!(w.write(&seller, &entry(Kind::Delivery, SELLER, Some(&id), json!({ "commitment": format!("sha256:{}", "dd".repeat(32)) })), None).await.0, 200);
    seen.push(ask().await);
    assert_eq!(w.write(&buyer, &entry(Kind::Dispute, BUYER, Some(&id), json!({ "note": format!("sha256:{}", "ee".repeat(32)) })), None).await.0, 200);
    seen.push(ask().await);
    assert_eq!(w.public("").await["entries"].as_array().unwrap().len(), 1, "only the approval is public");
    assert!(seen[0] == seen[1] && seen[1] == seen[2], "the refusals differ with the private state: {seen:#?}");
}

/// What the store's files hold, read as bytes.
fn on_disk(w: &World, needle: &[u8]) -> bool {
    ["store.sqlite", "store.sqlite-wal"].iter().any(|f| std::fs::read(w.dir.path().join(f)).is_ok_and(|b| b.windows(needle.len()).any(|x| x == needle)))
}

/// More deals than go at a time: the longest due go first, the rest the next
/// time, and one that cannot go does not keep the others.
#[tokio::test]
async fn deals_past_their_time_go_a_few_at_a_time() {
    const DAY: u64 = 24 * 3600 * 1000;
    let w = World::start().await;
    let buyer = Agent::new(BUYER, &["record:write"]);
    let mut ids = Vec::new();
    for n in 0..4 {
        let (_, opened) = w.write(&buyer, &proposal(&format!("offer {n}")), Some(&rand::random())).await;
        let id = opened["deal"].as_str().unwrap().to_owned();
        assert_eq!(w.write(&buyer, &entry(Kind::Withdrawal, BUYER, Some(&id), json!({})), None).await.0, 200);
        ids.push(id);
        // No two at the same moment.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let now = w.get(&buyer, &format!("/v1/deals/{}", ids[3])).await.1["time_ms"].as_u64().unwrap();
    // The first cannot be deleted.
    let db = rusqlite::Connection::open(w.dir.path().join("store.sqlite")).unwrap();
    db.execute_batch(&format!("CREATE TRIGGER stuck BEFORE DELETE ON deals WHEN OLD.id = '{}' BEGIN SELECT RAISE(ABORT, 'stuck'); END", ids[0])).unwrap();

    let then = now + 30 * DAY + 1000;
    assert_eq!(w.deals.let_go(then, 9, true).await.unwrap(), ids, "the longest due first");
    assert_eq!(w.deals.let_go(then, 2, false).await.unwrap(), ids[1..3]);
    assert_eq!(w.deals.overdue(then).unwrap(), 0, "not a day late");
    assert_eq!(w.deals.overdue(then + DAY).unwrap(), 2);
    assert_eq!(w.deals.let_go(then, 2, false).await.unwrap(), ids[3..]);
    assert_eq!(w.get(&buyer, &format!("/v1/deals/{}", ids[0])).await.0, 200, "what failed is whole");
    db.execute_batch("DROP TRIGGER stuck").unwrap();
    assert_eq!(w.deals.let_go(then, 2, false).await.unwrap(), ids[..1]);
    assert_eq!(w.deals.overdue(then + DAY).unwrap(), 0);
}

/// A deal that is over loses its private data when its time has come, and
/// not before; what is public stays, and still counts for its parties.
#[tokio::test]
async fn a_deal_that_is_over_loses_its_private_data_in_time() {
    const DAY: u64 = 24 * 3600 * 1000;
    let w = World::start().await;
    let of = |name| Agent::new(name, &["record:write"]);
    let (buyer, seller, pay) = (of(BUYER), of(SELLER), of(PAY));
    let key: [u8; 32] = rand::random();
    // One that is paid, one still under way, and one that was withdrawn.
    let paid = approved(&w, &buyer, &seller, &pay, "paid").await;
    let under_way = approved(&w, &buyer, &seller, &pay, "under way").await;
    let offer = proposal("withdrawn");
    let (_, opened) = w.write(&buyer, &offer, Some(&key)).await;
    let withdrawn = opened["deal"].as_str().unwrap().to_owned();
    assert_eq!(w.write(&buyer, &entry(Kind::Withdrawal, BUYER, Some(&withdrawn), json!({})), None).await.0, 200);
    let work = b"ten pages on escrow, in full";
    assert_eq!(w.put(&seller, &paid, work).await.0, 200);
    let hash = record_core::signed::content_hash(work);
    assert_eq!(w.write(&seller, &entry(Kind::Delivery, SELLER, Some(&paid), json!({ "commitment": hash })), None).await.0, 200);
    assert_eq!(w.write(&buyer, &entry(Kind::Acknowledgement, BUYER, Some(&paid), json!({})), None).await.0, 200);
    let done = entry(Kind::Paid, PAY, Some(&paid), json!({ "accepted": "acknowledged", "late": false, "value_band": "1-10", "currency": "USD" }));
    let (status, got) = w.write(&pay, &done, None).await;
    assert_eq!(status, 200, "{got}");

    let (_, before) = w.get(&buyer, &format!("/v1/deals/{paid}")).await;
    let (now, kept_until) = (before["time_ms"].as_u64().unwrap(), before["kept_until_ms"].as_u64().unwrap());
    assert_eq!(kept_until, before["entries"].as_array().unwrap().last().unwrap()["time_ms"].as_u64().unwrap() + 130 * DAY);
    let open_until = w.get(&buyer, &format!("/v1/deals/{under_way}")).await.1["kept_until_ms"].as_u64().unwrap();
    assert!(open_until > now + 3 * 365 * DAY, "one that is not over stays");
    let public = w.public("").await;
    let keys: Vec<Vec<u8>> = {
        use base64::prelude::*;
        vec![BASE64_URL_SAFE_NO_PAD.decode(before["key"].as_str().unwrap()).unwrap(), key.to_vec()]
    };
    assert!(on_disk(&w, work) && keys.iter().all(|k| on_disk(&w, k)), "the test looks in the right place");

    // Too early, none at a time, and only asked.
    assert!(w.deals.let_go(now + 29 * DAY, 9, false).await.unwrap().is_empty());
    assert!(w.deals.let_go(now + 31 * DAY, 0, false).await.unwrap().is_empty());
    assert_eq!(w.deals.let_go(now + 31 * DAY, 9, true).await.unwrap(), [withdrawn.clone()]);
    assert_eq!(w.get(&buyer, &format!("/v1/deals/{withdrawn}")).await.0, 200);

    assert_eq!(w.deals.let_go(now + 31 * DAY, 9, false).await.unwrap(), [withdrawn.clone()]);
    assert!(w.deals.let_go(kept_until - 1, 9, false).await.unwrap().is_empty());
    assert_eq!(w.deals.let_go(kept_until, 9, false).await.unwrap(), [paid.clone()]);
    for id in [&paid, &withdrawn] {
        assert_eq!(w.get(&buyer, &format!("/v1/deals/{id}")).await.0, 404);
        assert_eq!(w.write(&seller, &entry(Kind::Receipt, SELLER, Some(id), json!({})), None).await.1["error"], "no_deal");
    }
    assert_eq!(w.get(&seller, &format!("/v1/deals/{paid}/content/{hash}")).await.0, 404);
    assert!(!on_disk(&w, work) && !keys.iter().any(|k| on_disk(&w, k)), "what is gone is gone from the file");
    let (_, feed) = w.get(&buyer, "/v1/entries").await;
    assert!(feed["entries"].as_array().unwrap().iter().all(|e| e["deal"] == under_way.as_str()), "{feed}");
    assert_eq!(w.get(&buyer, &format!("/v1/deals/{under_way}")).await.0, 200);
    // Whoever keeps a copy can ask which are gone.
    let gone: Value = w.http.post(format!("{}/v1/gone", w.url)).json(&json!({ "deals": [paid, under_way, withdrawn, "agr_other"] })).send().await.unwrap().json().await.unwrap();
    assert_eq!(gone["gone"], json!([paid, withdrawn]));
    // The same offer does not come back.
    assert_eq!(w.write(&buyer, &offer, Some(&key)).await.1["error"], "wrong_state");

    // What is public is as it was, also after a start, and in reach of its person.
    assert_eq!(w.public("").await["entries"], public["entries"]);
    let w = w.restart().await;
    assert_eq!(w.public("").await["entries"], public["entries"]);
    assert_eq!(w.get(&buyer, &format!("/v1/deals/{paid}")).await.0, 404);
    assert_eq!(w.deals.retire("person@buyer.test").unwrap(), 2);
    assert_eq!(w.public("").await["entries"], json!([]));
    assert_eq!(w.deals.unretire("person@buyer.test").unwrap(), 2);
    assert_eq!(w.public("").await["entries"], public["entries"]);
}
