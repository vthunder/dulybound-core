//! What a stranger's presentations cost the record and the relay, with issuers
//! looked up as in production (`dev: false`), not pinned as in other tests.
//!
//! Real here: the record, the relay, the gate, `Verify::new(dev: false)`, the
//! DNS client, the proof checks, the HTTP clients, tokio's threads. Stand-ins,
//! all on this machine: the attester (answers signed by `TestAttester`, with
//! the limit of browserid-attester's `server.rs`: 40 queries at once, then 10
//! a second, for each address), the resolver for real chains (NXDOMAIN), and
//! the web server of every issuer.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use base64::prelude::*;
use browserid_core::device::{AccessCert, Binding, DeviceCert, Holder, HolderMatcher, Purpose, ScopeEntry, Warrant};
use browserid_core::status::{StatusList, StatusListToken};
use browserid_core::{Assertion, KeyPair, StatusRef};
use browserid_dnssec::testing::TestAttester;
use dulybound_identity::live::{Settings, Verify};
use record_core::deal::{Entry, Kind};
use record_core::full::halves;
use record_core::keys::key;
use record_core::signed::Signed;
use record_log::witness::Witness;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const RECORD: &str = "https://record.test";
const RELAY: &str = "https://relay.test";
const BROKER: &str = "broker.test";
const HONEST: &str = "honest.test";
const EVIL: &str = "evil.test";

// ---------------------------------------------------------------- the stubs

struct Net {
    attester: TestAttester,
    idp: KeyPair,
    web: String,
    queries: AtomicUsize,
    refused: AtomicUsize,
    real_queries: AtomicUsize,
    gets: AtomicUsize,
    doc_ms: AtomicU64,
    limited: AtomicBool,
    bucket: Mutex<(f64, Instant)>,
}

impl Net {
    fn attest(&self, domain: &str) {
        self.attester.attest(domain, &[self.idp.public_key()], Some(&self.web));
    }
    fn counts(&self) -> (usize, usize, usize, usize) {
        (self.queries.swap(0, SeqCst), self.refused.swap(0, SeqCst), self.real_queries.swap(0, SeqCst), self.gets.swap(0, SeqCst))
    }
    /// browserid-attester `server.rs`, `Limiter`.
    fn allow(&self) -> bool {
        if !self.limited.load(SeqCst) {
            return true;
        }
        let mut b = self.bucket.lock().unwrap();
        b.0 = (b.0 + b.1.elapsed().as_secs_f64() * 10.0).min(40.0);
        b.1 = Instant::now();
        if b.0 < 1.0 {
            return false;
        }
        b.0 -= 1.0;
        true
    }
    fn answer(&self, msg: &[u8]) -> Vec<u8> {
        let (mut pos, mut name) = (12, String::new());
        while msg[pos] != 0 {
            let len = msg[pos] as usize;
            name.push_str(std::str::from_utf8(&msg[pos + 1..pos + 1 + len]).unwrap());
            name.push('.');
            pos += len + 1;
        }
        let ty = u16::from_be_bytes([msg[pos + 1], msg[pos + 2]]);
        let domain = name.strip_prefix("_browserid.").unwrap_or(&name).trim_end_matches('.');
        let proof = self.attester.proof(if domain.is_empty() { "x.test" } else { domain });
        let (mut answers, mut denial) = (Vec::new(), Vec::new());
        let mut at = 0;
        while at < proof.len() {
            let start = at;
            while proof[at] != 0 {
                at += proof[at] as usize + 1;
            }
            let rr = u16::from_be_bytes([proof[at + 1], proof[at + 2]]);
            let data = at + 11;
            let len = u16::from_be_bytes([proof[at + 9], proof[at + 10]]) as usize;
            let of = if rr == 46 { u16::from_be_bytes([proof[data], proof[data + 1]]) } else { rr };
            at = data + len;
            if of == ty {
                answers.push(&proof[start..at]);
            } else if of == 47 && ty == 16 {
                denial.push(&proof[start..at]);
            }
        }
        let mut out = msg[..2].to_vec();
        out.extend(0x85a0u16.to_be_bytes());
        out.extend(1u16.to_be_bytes());
        out.extend((answers.len() as u16).to_be_bytes());
        out.extend((denial.len() as u16).to_be_bytes());
        out.extend(0u16.to_be_bytes());
        out.extend(&msg[12..pos + 5]);
        out.extend(answers.concat());
        out.extend(denial.concat());
        out
    }
}

async fn dns(net: &'static Net, l: tokio::net::TcpListener, real: bool) {
    loop {
        let (mut s, _) = l.accept().await.unwrap();
        tokio::spawn(async move {
            loop {
                let Ok(len) = s.read_u16().await else { return };
                let mut msg = vec![0; len as usize];
                if s.read_exact(&mut msg).await.is_err() {
                    return;
                }
                let out = if real {
                    net.real_queries.fetch_add(1, SeqCst);
                    let mut m = msg.clone();
                    (m[2], m[3]) = (0x81, 0x83);
                    m
                } else {
                    net.queries.fetch_add(1, SeqCst);
                    if !net.allow() {
                        net.refused.fetch_add(1, SeqCst);
                        return;
                    }
                    net.answer(&msg)
                };
                if s.write_u16(out.len() as u16).await.is_err() || s.write_all(&out).await.is_err() {
                    return;
                }
            }
        });
    }
}

fn net() -> &'static Net {
    static NET: OnceLock<&'static Net> = OnceLock::new();
    NET.get_or_init(|| {
        let bind = || {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.set_nonblocking(true).unwrap();
            (l.local_addr().unwrap().to_string(), l)
        };
        let ((real_at, real), (web_at, web)) = (bind(), bind());
        // Reached by name, as attester.browserid.me is.
        let att = std::net::TcpListener::bind(std::net::ToSocketAddrs::to_socket_addrs("localhost:0").unwrap().next().unwrap()).unwrap();
        att.set_nonblocking(true).unwrap();
        let att_at = format!("localhost:{}", att.local_addr().unwrap().port());
        let net: &'static Net = Box::leak(Box::new(Net {
            attester: TestAttester::new(9),
            idp: KeyPair::generate(),
            web: web_at,
            queries: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
            real_queries: AtomicUsize::new(0),
            gets: AtomicUsize::new(0),
            doc_ms: AtomicU64::new(0),
            limited: AtomicBool::new(false),
            bucket: Mutex::new((40.0, Instant::now())),
        }));
        for d in [BROKER, HONEST, EVIL] {
            net.attest(d);
        }
        // The production switches (browserid-dnssec `dns.rs`).
        for (k, v) in [
            ("BROWSERID_ATTESTER_ADDR", att_at.as_str()),
            ("BROWSERID_ATTESTER_KEYS", &net.attester.public_key().to_typed()),
            ("BROWSERID_DNS_RECURSIVE", &real_at),
        ] {
            unsafe { std::env::set_var(k, v) };
        }
        browserid_verifier::testing::reach_local_hosts();
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async move {
                tokio::spawn(dns(net, tokio::net::TcpListener::from_std(att).unwrap(), false));
                tokio::spawn(dns(net, tokio::net::TcpListener::from_std(real).unwrap(), true));
                let doc = move || async move {
                    net.gets.fetch_add(1, SeqCst);
                    tokio::time::sleep(Duration::from_millis(net.doc_ms.load(SeqCst))).await;
                    axum::Json(json!({ "keys": [net.idp.public_key().to_typed()] }))
                };
                // A revocation list with nobody on it: `big` ones inflate to 4 MiB.
                let list = move |axum::extract::Path((iss, name)): axum::extract::Path<(String, String)>| async move {
                    net.gets.fetch_add(1, SeqCst);
                    let uri = format!("http://{}/status/{iss}/{name}", net.web);
                    let bits = if name.starts_with("big") { 4 * 1024 * 1024 * 8 - 1 } else { 1024 };
                    let list = StatusList::from_revoked([], bits);
                    StatusListToken::create(&iss, &uri, &list, &net.idp).unwrap().encoded().to_owned()
                };
                let page = move || async move {
                    net.gets.fetch_add(1, SeqCst);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    "x".repeat(4 * 1024 * 1024 - 1)
                };
                let app = axum::Router::new()
                    .route("/.well-known/browserid", axum::routing::get(doc))
                    .route("/status/{iss}/{name}", axum::routing::get(list))
                    .route("/any/{page}", axum::routing::get(page));
                axum::serve(tokio::net::TcpListener::from_std(web).unwrap(), app).await.unwrap();
            });
        });
        net
    })
}

/// One test at a time: the stubs and the settings are the process's.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    let g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let n = net();
    n.limited.store(false, SeqCst);
    n.doc_ms.store(0, SeqCst);
    *n.bucket.lock().unwrap() = (40.0, Instant::now());
    n.counts();
    g
}

// ------------------------------------------------------------- the services

struct Service {
    url: String,
    audience: &'static str,
    rt: Option<tokio::runtime::Runtime>,
    _dir: tempfile::TempDir,
}

fn settings(audience: &str) -> Settings {
    Settings { audience: audience.into(), accepted_fallbacks: vec![BROKER.into()], trust_issuers: Vec::new(), dev: false }
}

/// Each service has a runtime of its own, as its process has: one worker, as
/// on a host with one processor, and tokio's 512 blocking threads.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap()
}

/// The record with a gate for its countersigner, reached by name.
fn record() -> Service {
    net();
    let dir = tempfile::tempdir().unwrap();
    let (rt, gates) = (runtime(), runtime());
    let url = tokio::task::block_in_place(|| rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let gate_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        gate_listener.set_nonblocking(true).unwrap();
        let gate_url = format!("http://localhost:{}", gate_listener.local_addr().unwrap().port());
        let gate_vkey = key("gate.test/g", &[11; 32]).unwrap().verifier_key;
        let log = record_log::log::Log::open(&dir.path().join("log.sqlite"), &dir.path().join("public"), key("record.test/log", &[9; 32]).unwrap()).unwrap();
        let log_vkey = log.verifier_key().to_owned();
        let options = record_log::sequencer::Options { gather: Duration::from_millis(10), witnesses: vec![Witness::new(&gate_url, &gate_vkey).unwrap()], ..Default::default() };
        let sequencer = record_log::sequencer::Sequencer::start(log, options);
        let verify = record_log::signed::Verify::new(&settings(RECORD)).unwrap();
        let deals = Arc::new(record_log::deals::Deals::new(sequencer.clone(), record_log::store::Store::open(&dir.path().join("store.sqlite")).unwrap(), verify));
        let app = record_log::http::App { sequencer, countersigners: vec![gate_vkey], admin_token: "admin".into(), gate_token: "gate-token".into() };
        let public = dir.path().join("public");
        tokio::spawn(async move { axum::serve(listener, record_log::http::router(app, Some(deals), public)).await.unwrap() });
        let gate = Arc::new(
            record_gate::Gate::open(
                &dir.path().join("gate"),
                record_gate::Settings { name: "gate.test/g".into(), seed: [11; 32], log_origin: "record.test/log".into(), log_vkey, log_url: url.clone(), log_token: "gate-token".into(), grace: Duration::from_secs(60), pause_over: Duration::from_secs(300), limits: record_gate::limits::Limits::default(), sign_in: None, lost_stamps_below: 0 },
            )
            .unwrap(),
        );
        gates.spawn(async move { axum::serve(tokio::net::TcpListener::from_std(gate_listener).unwrap(), record_gate::router(gate)).await.unwrap() });
        url
    }));
    std::mem::forget(gates);
    Service { url, audience: RECORD, rt: Some(rt), _dir: dir }
}

fn relay() -> Service {
    net();
    let dir = tempfile::tempdir().unwrap();
    let rt = runtime();
    let url = tokio::task::block_in_place(|| rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let relay = Arc::new(dulybound_relay::Relay::open(&dir.path().join("relay.sqlite"), Verify::new(&settings(RELAY)).unwrap(), dulybound_relay::Limits::default()).unwrap());
        tokio::spawn(async move { axum::serve(listener, dulybound_relay::router(relay)).await.unwrap() });
        url
    }));
    Service { url, audience: RELAY, rt: Some(rt), _dir: dir }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

// ------------------------------------------------------------ presentations

fn list(iss: &str, name: &str) -> StatusRef {
    StatusRef { uri: format!("http://{}/status/{iss}/{name}", net().web), idx: 1 }
}

/// One that checks: `actor@domain` for `person@domain`, all issued by `domain`.
fn good(audience: &str, domain: &str, warrant: StatusRef) -> (String, String, KeyPair) {
    let (idp, access, owner, hour) = (&net().idp, KeyPair::generate(), KeyPair::generate(), chrono::Duration::hours(1));
    let (actor, person) = (format!("agent@{domain}"), format!("person@{domain}"));
    let holder = || Holder::new("ag.k1").unwrap();
    let binding = Binding::Holder { matcher: HolderMatcher::new("ag.k1").unwrap() };
    let scopes = ["record:write", "message"].map(|s| ScopeEntry::Bare(s.into())).to_vec();
    let w = Warrant::create_v2(&person, &actor, binding, audience, scopes, hour, &owner, warrant).unwrap();
    let config = DeviceCert::create(domain, &owner.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(), vec![person], hour, idp, Some(list(domain, "certs"))).unwrap();
    let cert = AccessCert::create(domain, &actor, holder(), &access.public_key(), hour, idp, Some(list(domain, "certs"))).unwrap();
    let assertion = Assertion::create(audience, chrono::Duration::minutes(5), &access).unwrap();
    (format!("{}~{}~{}~{}", cert.encoded(), assertion.encoded(), w.encoded(), config.encoded()), actor, access)
}

/// One that only reads as one: nothing in it is signed. Each of its parts
/// names a domain, issued by `iss` (or by the domain itself).
fn made_up(audience: &str, domains: [&str; 3], iss: Option<&str>, registry: Option<&str>) -> String {
    static KEY: OnceLock<String> = OnceLock::new();
    let key = KEY.get_or_init(|| KeyPair::generate().public_key().to_typed());
    let now = chrono::Utc::now().timestamp();
    let part = |mut claims: Value| {
        claims["iat"] = json!(now);
        if claims["typ"] != "browserid-agent-registration-v1" {
            claims["exp"] = json!(now + 3600);
        }
        format!("e30.{}.AA", BASE64_URL_SAFE_NO_PAD.encode(claims.to_string()))
    };
    let [a, b, c] = domains;
    let by = |d: &str| iss.filter(|_| d.ends_with(".example")).unwrap_or(d).to_owned();
    let uri = registry.unwrap_or("https://nowhere.test/list");
    let host = uri.split('/').nth(2).unwrap().split(':').next().unwrap();
    let status = json!({ "uri": uri, "idx": 1 });
    let binding = json!({ "kind": "holder", "matcher": "ag.k1" });
    let cert = |d: &str| part(json!({ "typ": "browserid-device-cert-v1", "iss": by(d), "purpose": "authorization", "holder": "br.main", "identities": [format!("p@{d}")], "public-key": key }));
    let mut out = vec![
        part(json!({ "typ": "browserid-access-cert-v1", "iss": by(a), "identity": format!("x@{a}"), "holder": "ag.k1", "public-key": key })),
        part(json!({ "aud": audience })),
    ];
    if registry.is_some() {
        out.push(part(json!({ "typ": "browserid-agent-record-v1", "grantor": format!("p@{b}"), "manager": format!("p@{c}"), "grantee": format!("x@{a}"), "binding": binding, "audience": audience, "scopes": ["message"], "parent": format!("sha256:{}", BASE64_URL_SAFE_NO_PAD.encode([0; 32])), "status": status })));
        out.push(cert(c));
        out.push(part(json!({ "typ": "browserid-agent-registration-v1", "iss": host, "grantor": format!("p@{b}"), "manager": format!("p@{c}"), "grantee": format!("x@{a}"), "status": status })));
    }
    out.push(part(json!({ "typ": "browserid-warrant-v2", "grantor": format!("p@{b}"), "grantee": format!("p@{c}"), "binding": binding, "audience": audience, "scopes": ["manage:agents", "message"], "status": status })));
    out.push(cert(b));
    out.join("~")
}

fn unique() -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    format!("m{}.example", N.fetch_add(1, SeqCst))
}

// ----------------------------------------------------------------- the asks

type Answer = Result<(u16, Value), String>;

async fn ask(http: &reqwest::Client, r: reqwest::RequestBuilder, secs: u64) -> (Answer, Duration) {
    let _ = http;
    let at = Instant::now();
    let a = async {
        let r = r.timeout(Duration::from_secs(secs)).send().await.map_err(|e| if e.is_timeout() { "no answer".to_owned() } else { e.to_string() })?;
        let status = r.status().as_u16();
        Ok((status, r.json().await.unwrap_or(Value::Null)))
    }
    .await;
    (a, at.elapsed())
}

/// The caller's deals, or messages.
fn read_deals(http: &reqwest::Client, s: &Service, p: &str) -> reqwest::RequestBuilder {
    http.get(format!("{}/v1/{}", s.url, if s.audience == RECORD { "deals" } else { "messages" })).header("authorization", format!("BrowserID {p}"))
}

/// A proposal, signed and ready to send.
fn proposal(http: &reqwest::Client, s: &Service, domain: &str) -> reqwest::RequestBuilder {
    let (presentation, by, access) = good(RECORD, domain, list(domain, "registry"));
    let (body, half) = halves(
        json!({ "parties": { "proposer": by, "acceptor": "seller@seller.test" }, "roles": { "payer": by, "payee": "seller@seller.test" }, "adjudicator": "judge@judge.test", "paymaster": "pay@pay.test" }),
        json!({
            "mode": "commitment", "commitment": format!("sha256:{}", "a".repeat(64)), "payment": "on_completion",
            "price": { "amount": "5.00", "currency": "USD" },
            "contribution": { "recipient": null, "fn": "max", "amount": "0.01", "percentage": 0.01 },
            "schedule": { "deliver_secs": 3600, "review_secs": 1800, "max_revisions": 1 },
            "expires_at": chrono::Utc::now().timestamp() as u64 + 3600,
        }),
        &rand::random(),
    );
    let e = Entry { v: 1, deal: None, kind: Kind::Proposal, by, body, carries: Vec::new() };
    let signed = Signed { entry: BASE64_URL_SAFE_NO_PAD.encode(e.bytes()), presentation, signature: BASE64_URL_SAFE_NO_PAD.encode(access.sign(&Signed::message(&e))) };
    let mut b = serde_json::to_value(signed).unwrap();
    b["private"] = half;
    b["key"] = json!(BASE64_URL_SAFE_NO_PAD.encode([5u8; 32]));
    http.post(format!("{}/v1/entries", s.url)).json(&b)
}

fn say(a: &(Answer, Duration)) -> String {
    match &a.0 {
        Ok((s, v)) => format!("{s} {} in {:?}", v["detail"].as_str().map_or_else(|| if v["receipt"].is_object() { "with receipt".into() } else { v.to_string().chars().take(60).collect::<String>() }, |d| d.chars().take(110).collect()), a.1),
        Err(e) => format!("{} after {:?}", e.chars().take(100).collect::<String>(), a.1),
    }
}

fn rss_mb() -> u64 {
    let out = std::process::Command::new("ps").args(["-o", "rss=", "-p", &std::process::id().to_string()]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().unwrap() / 1024
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().pool_max_idle_per_host(0).build().unwrap()
}

// ------------------------------------------------------------ what must hold

/// Ten requests a second that nobody signed.
#[tokio::test(flavor = "multi_thread")]
async fn an_honest_caller_is_served_while_a_stranger_sends_made_up_presentations() {
    let _one = alone();
    let (n, s, http) = (net(), record(), client());
    n.limited.store(true, SeqCst);
    let honest = good(RECORD, HONEST, list(HONEST, "registry")).0;
    assert!(matches!(ask(&http, read_deals(&http, &s, &honest), 30).await.0, Ok((200, _))));
    let (h2, url) = (http.clone(), s.url.clone());
    let stranger = tokio::spawn(async move {
        loop {
            let p = made_up(RECORD, [HONEST, &unique(), &unique()], Some(BROKER), Some("http://127.0.0.1:1/x"));
            tokio::spawn(h2.get(format!("{url}/v1/deals")).header("authorization", format!("BrowserID {p}")).send());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (mut served, mut why) = (0, String::new());
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let a = ask(&http, read_deals(&http, &s, &honest), 30).await;
        if matches!(a.0, Ok((200, _))) { served += 1 } else { why = say(&a) }
    }
    stranger.abort();
    assert_eq!(served, 20, "{why}");
}

/// What is kept about an issuer stays, whoever names it.
#[tokio::test(flavor = "multi_thread")]
async fn naming_an_issuer_does_not_have_it_looked_up_each_time() {
    let _one = alone();
    let (n, s, http) = (net(), record(), client());
    ask(&http, read_deals(&http, &s, &good(RECORD, HONEST, list(HONEST, "registry")).0), 30).await;
    n.counts();
    for _ in 0..20 {
        let a = ask(&http, read_deals(&http, &s, &made_up(RECORD, [HONEST; 3], None, None)), 30).await;
        assert!(matches!(a.0, Ok((401, _))));
    }
    let queries = n.counts().0;
    assert!(queries <= 4, "{queries} queries to the attester for one issuer");
}

/// A list of 5 KB unpacks to 4 MiB.
#[tokio::test(flavor = "multi_thread")]
async fn a_strangers_revocation_lists_do_not_fill_the_memory() {
    let _one = alone();
    for (what, s) in [("record", record()), ("relay", relay())] {
        let http = client();
        let before = rss_mb();
        for i in 0..100 {
            let p = good(s.audience, EVIL, list(EVIL, &format!("big-{what}-{i}"))).0;
            ask(&http, read_deals(&http, &s, &p), 30).await;
        }
        let grown = rss_mb().saturating_sub(before);
        assert!(grown < 60, "{what}: 100 requests of 19 KB, and {grown} MB more");
    }
}

/// Names that nobody resolves take no threads from the log.
#[tokio::test(flavor = "multi_thread")]
async fn the_log_is_served_and_signed_while_a_strangers_names_hang() {
    let _one = alone();
    let (s, http) = (record(), client());
    for domain in [HONEST, EVIL] {
        ask(&http, read_deals(&http, &s, &good(RECORD, domain, list(domain, "registry")).0), 30).await;
    }
    for _ in 0..700 {
        let p = made_up(RECORD, [EVIL; 3], None, Some(&format!("https://{}.silent.test/l", unique())));
        tokio::spawn(read_deals(&http, &s, &p).timeout(Duration::from_millis(300)).send());
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let (checkpoint, write) = tokio::join!(ask(&http, http.get(format!("{}/checkpoint", s.url)), 60), ask(&http, proposal(&http, &s, HONEST), 60));
    let receipt = write.0.as_ref().is_ok_and(|(_, v)| v["receipt"].is_object());
    assert!(checkpoint.1 < Duration::from_secs(2) && receipt, "/checkpoint took {:?}; an honest entry took {:?}, with a receipt: {receipt}", checkpoint.1, write.1);
}

/// An address is not remembered whole, however long it is. 900 KB bodies.
#[tokio::test(flavor = "multi_thread")]
async fn long_addresses_that_fail_do_not_fill_the_memory() {
    let _one = alone();
    let (s, http) = (record(), client());
    let entry = Entry { v: 1, deal: None, kind: Kind::Proposal, by: "x@a.test".into(), body: json!({}), carries: Vec::new() };
    let mut before = 0;
    for i in 0..220 {
        if i == 20 {
            before = rss_mb();
        }
        let p = made_up(RECORD, [HONEST; 3], None, Some(&format!("http://a.test/{i}/{}", "x".repeat(210_000))));
        let b = json!({ "entry": BASE64_URL_SAFE_NO_PAD.encode(entry.bytes()), "presentation": p, "signature": "" });
        assert!(b.to_string().len() < 1_000_000);
        ask(&http, http.post(format!("{}/v1/entries", s.url)).json(&b), 30).await;
    }
    let grown = rss_mb().saturating_sub(before);
    assert!(grown < 30, "200 requests of under 1 MB, and {grown} MB more");
}

/// No address is fetched because a presentation nobody signed names it.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_fetched_from_an_address_in_an_unsigned_presentation() {
    let _one = alone();
    let (n, s, http) = (net(), record(), client());
    ask(&http, read_deals(&http, &s, &good(RECORD, EVIL, list(EVIL, "registry")).0), 30).await;
    n.counts();
    for i in 0..20 {
        let p = made_up(RECORD, [EVIL; 3], None, Some(&format!("http://{}/any/{i}", n.web)));
        let _ = read_deals(&http, &s, &p).timeout(Duration::from_millis(60)).send().await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let gets = n.counts().3;
    assert!(gets <= 1, "{gets} requests went out to another's host for 20");
}

/// The same with every signature good, by issuers nobody has heard of: only
/// a lookup tells. A fresh domain each time.
#[tokio::test(flavor = "multi_thread")]
async fn an_honest_caller_is_served_while_made_up_issuers_sign() {
    let _one = alone();
    let (n, s, http) = (net(), record(), client());
    n.limited.store(true, SeqCst);
    let honest = good(RECORD, HONEST, list(HONEST, "registry")).0;
    assert!(matches!(ask(&http, read_deals(&http, &s, &honest), 30).await.0, Ok((200, _))));
    let (h2, url) = (http.clone(), s.url.clone());
    let stranger = tokio::spawn(async move {
        loop {
            let p = good(RECORD, &unique(), list(EVIL, "registry")).0;
            tokio::spawn(h2.get(format!("{url}/v1/deals")).header("authorization", format!("BrowserID {p}")).send());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    tokio::time::sleep(Duration::from_secs(4)).await;
    let (mut served, mut why) = (0, String::new());
    for i in 0..20 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        // Half of them by people of the accepted fallback, first seen now.
        let p = if i % 2 == 0 { honest.clone() } else { good(RECORD, BROKER, list(BROKER, "registry")).0 };
        let a = ask(&http, read_deals(&http, &s, &p), 30).await;
        if matches!(a.0, Ok((200, _))) { served += 1 } else { why = say(&a) }
    }
    stranger.abort();
    let refused = n.counts().1;
    assert_eq!((served, refused), (20, 0), "{why}");
}

/// Names that hang in presentations that do check: they cost their sender
/// time, and nobody else.
#[tokio::test(flavor = "multi_thread")]
async fn hanging_names_in_good_presentations_take_no_threads() {
    let _one = alone();
    let (s, http) = (record(), client());
    ask(&http, read_deals(&http, &s, &good(RECORD, HONEST, list(HONEST, "registry")).0), 30).await;
    for i in 0..300 {
        let hangs = StatusRef { uri: format!("https://{i}.silent.test/l"), idx: 1 };
        tokio::spawn(read_deals(&http, &s, &good(RECORD, EVIL, hangs).0).send());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (checkpoint, write) = tokio::join!(ask(&http, http.get(format!("{}/checkpoint", s.url)), 60), ask(&http, proposal(&http, &s, HONEST), 60));
    let receipt = write.0.as_ref().is_ok_and(|(_, v)| v["receipt"].is_object());
    assert!(checkpoint.1 < Duration::from_secs(2) && receipt, "/checkpoint took {:?}; an honest entry: {}", checkpoint.1, say(&write));
}

/// Nobody could look the caller up: 503, not a refusal for good.
#[tokio::test(flavor = "multi_thread")]
async fn a_lookup_that_fails_is_not_a_bad_presentation() {
    let _one = alone();
    let (n, s, http) = (net(), record(), client());
    n.limited.store(true, SeqCst);
    *n.bucket.lock().unwrap() = (-100.0, Instant::now());
    let a = ask(&http, read_deals(&http, &s, &good(RECORD, HONEST, list(HONEST, "registry")).0), 30).await;
    assert!(matches!(&a.0, Ok((503, v)) if v["error"] == "unavailable"), "{}", say(&a));
}
