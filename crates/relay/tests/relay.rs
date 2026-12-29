//! Messages and statements through a running relay: who may send, who may
//! read, what the relay sees, and what a reader can check.

use std::sync::Arc;
use std::time::Duration;

use browserid_core::device::{AccessCert, Binding, DeviceCert, Holder, HolderMatcher, Purpose, ScopeEntry, Warrant};
use browserid_core::{Assertion, KeyPair, StatusRef};
use dulybound_identity::live::{Settings, Verify};
use dulybound_identity::Issuers;
use dulybound_relay::{router, Limits, Relay};
use relay_client::{Client, Error};
use relay_core::seal::SecretKey;
use relay_core::{Message, Signed, Statement, StatementKind, Text};
use serde_json::{json, Value};

const RELAY: &str = "https://relay.test";
const ISSUER: &str = "idp.test";
const ADA: &str = "ada-agent@ada.test";
const BOB: &str = "bob-agent@bob.test";

struct Agent {
    name: &'static str,
    access: KeyPair,
    owner: KeyPair,
    scope: &'static str,
    seal: SecretKey,
}

impl Agent {
    fn new(name: &'static str) -> Self {
        Self { name, access: KeyPair::generate(), owner: KeyPair::generate(), scope: "message", seal: SecretKey::generate() }
    }

    /// `minutes` sets apart presentations made in the same second.
    fn present(&self, issuer: &KeyPair, minutes: i64) -> String {
        let hour = chrono::Duration::hours(1);
        let person = format!("person@{}", self.name.split('@').nth(1).unwrap());
        let status = StatusRef { uri: "https://idp.test/status".into(), idx: 1 };
        let matcher = HolderMatcher::new("ag.k1").unwrap();
        let warrant = Warrant::create_v2(&person, self.name, Binding::Holder { matcher }, RELAY, vec![ScopeEntry::Bare(self.scope.into())], hour, &self.owner, status).unwrap();
        let config = DeviceCert::create(ISSUER, &self.owner.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(), vec![person], hour, issuer, None).unwrap();
        format!(
            "{}~{}~{}~{}",
            AccessCert::create(ISSUER, self.name, Holder::new("ag.k1").unwrap(), &self.access.public_key(), hour, issuer, None).unwrap().encoded(),
            Assertion::create(RELAY, chrono::Duration::minutes(minutes), &self.access).unwrap().encoded(),
            warrant.encoded(),
            config.encoded(),
        )
    }
}

struct World {
    url: String,
    issuer: KeyPair,
    client: Client,
    _dir: tempfile::TempDir,
}

async fn start(limits: Limits) -> World {
    let dir = tempfile::tempdir().unwrap();
    let issuer = KeyPair::generate();
    let verify = Verify::new(&Settings { audience: RELAY.into(), accepted_fallbacks: vec![ISSUER.into()], trust_issuers: vec![(ISSUER.into(), issuer.public_key().to_typed())], dev: true }).unwrap();
    let relay = Arc::new(Relay::open(&dir.path().join("relay.sqlite"), verify, limits).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router(relay)).await.unwrap() });
    let client = Client::new(&url, RELAY, Issuers::pinned([(ISSUER.to_owned(), issuer.public_key())]));
    World { url, issuer, client, _dir: dir }
}

fn soon() -> u64 {
    chrono::Utc::now().timestamp() as u64 + 3600
}

impl World {
    async fn leave_key(&self, a: &Agent) {
        self.client.state(&self.sign(a, &Statement::sealing_key(a.name, &a.seal.public(), soon()))).await.unwrap();
    }

    fn sign<T: relay_core::Object>(&self, a: &Agent, object: &T) -> Signed {
        Signed::new(object, &a.present(&self.issuer, 5), a.access.secret_bytes()).unwrap()
    }

    async fn say(&self, from: &Agent, to: &str, words: &str) -> Result<String, Error> {
        let keys = self.client.keys(to).await?;
        let text = Text { kind: "text".into(), re: None, body: json!({ "text": words }) };
        let m = Message::seal(from.name, to, &keys, &text, soon())?;
        self.client.send(&self.sign(from, &m)).await.map(|()| m.id)
    }
}

#[tokio::test]
async fn a_message_reaches_its_reader_sealed_and_signed() {
    let w = start(Limits::default()).await;
    let (ada, bob) = (Agent::new(ADA), Agent::new(BOB));
    // Nobody can write to someone who left no key.
    assert!(matches!(w.say(&ada, BOB, "hello").await, Err(Error::Unchecked(_))));
    w.leave_key(&bob).await;

    // Bob waits, and has the message as soon as it is sent.
    let started = std::time::Instant::now();
    let me = bob.present(&w.issuer, 4);
    let (page, sent) = tokio::join!(w.client.read(&me, 0, 20), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        w.say(&ada, BOB, "ten pages by Friday?").await.unwrap()
    });
    assert!(started.elapsed() < Duration::from_secs(5));
    let page = page.unwrap();
    assert_eq!(page.messages.len(), 1);
    let raw = serde_json::to_string(&page.messages[0]).unwrap();
    assert!(!raw.contains("Friday"));

    let (message, who) = w.client.open(BOB, &page.messages[0]).await.unwrap();
    assert_eq!((who.actor.as_str(), who.person.as_str(), &message.id), (ADA, "person@ada.test", &sent));
    assert_eq!(message.unseal(&bob.seal).unwrap().body["text"], "ten pages by Friday?");

    // It stays until Bob says it was read; only Bob can.
    let place = page.messages[0].place;
    assert_eq!(page.next, place);
    w.client.done(&ada.present(&w.issuer, 4), place).await.unwrap();
    assert_eq!(w.client.read(&bob.present(&w.issuer, 4), 0, 0).await.unwrap().messages.len(), 1);
    assert!(w.client.read(&bob.present(&w.issuer, 4), place, 0).await.unwrap().messages.is_empty());
    w.client.done(&bob.present(&w.issuer, 4), place).await.unwrap();
    assert!(w.client.read(&bob.present(&w.issuer, 4), 0, 0).await.unwrap().messages.is_empty());
    assert!(w.client.read(&ada.present(&w.issuer, 4), 0, 0).await.unwrap().messages.is_empty());
}

#[tokio::test]
async fn the_relay_refuses_what_its_signer_may_not_send() {
    let w = start(Limits { sent_per_hour: 4, waiting_from_one: 2, waiting: 3, ..Limits::default() }).await;
    let (ada, bob, carol) = (Agent::new(ADA), Agent::new(BOB), Agent::new("carol-agent@carol.test"));
    for a in [&ada, &bob, &carol] {
        w.leave_key(a).await;
    }
    let keys = w.client.keys(BOB).await.unwrap();
    let text = Text { kind: "text".into(), re: None, body: json!({}) };
    let rule = |r: Result<(), Error>| r.unwrap_err().rule().unwrap_or("unchecked").to_owned();

    // In someone else's name; altered; without the scope; already expired.
    let as_bob = Message::seal(BOB, ADA, &keys, &text, soon()).unwrap();
    assert_eq!(rule(w.client.send(&w.sign(&ada, &as_bob)).await), "bad_object");
    let good = Message::seal(ADA, BOB, &keys, &text, soon()).unwrap();
    let mut altered = w.sign(&ada, &good);
    altered.object = w.sign(&ada, &Message { to: "mallory@x.test".into(), ..good.clone() }).object;
    assert_eq!(rule(w.client.send(&altered).await), "bad_object");
    let other = Agent { scope: "record:write", ..Agent::new(ADA) };
    assert_eq!(rule(w.client.send(&w.sign(&other, &good)).await), "no_scope");
    let old = Message::seal(ADA, BOB, &keys, &text, soon() - 7200).unwrap();
    assert_eq!(rule(w.client.send(&w.sign(&ada, &old)).await), "bad_request");

    // Once each; so many waiting from one sender, and in all; so many an hour.
    w.client.send(&w.sign(&ada, &good)).await.unwrap();
    assert_eq!(rule(w.client.send(&w.sign(&ada, &good)).await), "repeated");
    w.say(&ada, BOB, "two").await.unwrap();
    assert_eq!(w.say(&ada, BOB, "three").await.unwrap_err().rule(), Some("mailbox_full"));
    w.say(&carol, BOB, "three").await.unwrap();
    assert_eq!(w.say(&carol, BOB, "four").await.unwrap_err().rule(), Some("mailbox_full"));
    w.say(&ada, "carol-agent@carol.test", "three").await.unwrap();
    w.say(&ada, "carol-agent@carol.test", "four").await.unwrap();
    assert_eq!(w.say(&ada, ADA, "five").await.unwrap_err().rule(), Some("too_many"));
}

#[tokio::test]
async fn a_read_that_waited_is_checked_again_before_it_answers() {
    let w = start(Limits::default()).await;
    let (ada, bob) = (Agent::new(ADA), Agent::new(BOB));
    w.leave_key(&ada).await;
    w.leave_key(&bob).await;
    // Bob's presentation signs a message while a read waits on it: whoever
    // has the message has the presentation too.
    let to = w.client.keys(ADA).await.unwrap();
    let text = Text { kind: "text".into(), re: None, body: json!({}) };
    let signed = w.sign(&bob, &Message::seal(BOB, ADA, &to, &text, soon()).unwrap());
    let (read, ()) = tokio::join!(w.client.read(&signed.presentation, 0, 20), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        w.client.send(&signed).await.unwrap();
        w.say(&ada, BOB, "for bob alone").await.unwrap();
    });
    assert_eq!(read.unwrap_err().rule(), Some("spent_presentation"));
}

#[tokio::test]
async fn what_came_with_a_message_opens_no_mailbox() {
    let w = start(Limits::default()).await;
    let (ada, bob) = (Agent::new(ADA), Agent::new(BOB));
    w.leave_key(&bob).await;
    w.say(&ada, BOB, "hello").await.unwrap();
    let got = w.client.read(&bob.present(&w.issuer, 4), 0, 0).await.unwrap();
    // Bob holds Ada's presentation now. So does anyone who fetched Bob's key.
    assert_eq!(w.client.read(&got.messages[0].signed.presentation, 0, 0).await.unwrap_err().rule(), Some("spent_presentation"));
    let left: Value = reqwest::get(format!("{}/v1/statements/{BOB}", w.url)).await.unwrap().json().await.unwrap();
    let bobs = left["statements"][0]["signed"]["presentation"].as_str().unwrap();
    assert_eq!(w.client.read(bobs, 0, 0).await.unwrap_err().rule(), Some("spent_presentation"));
}

#[tokio::test]
async fn anyone_reads_a_statement_and_the_relay_cannot_make_one_up() {
    let w = start(Limits::default()).await;
    let pay = Agent::new("paymaster@pay.test");
    let card = |fee: &str| Statement { v: 1, by: pay.name.into(), kind: StatementKind::Card, body: json!({ "fee": fee }), expires_at: soon() };
    w.client.state(&w.sign(&pay, &card("1.00"))).await.unwrap();
    // A new card takes the old one's place. Keys stand side by side.
    w.client.state(&w.sign(&pay, &card("0.50"))).await.unwrap();
    let cards = w.client.statements(pay.name, StatementKind::Card).await.unwrap();
    assert_eq!((cards.len(), &cards[0].0.body), (1, &json!({ "fee": "0.50" })));
    w.leave_key(&pay).await;
    let second = SecretKey::generate();
    w.client.state(&w.sign(&pay, &Statement::sealing_key(pay.name, &second.public(), soon()))).await.unwrap();
    let mut ids: Vec<String> = w.client.keys(pay.name).await.unwrap().iter().map(|k| k.id()).collect();
    ids.sort();
    let mut want = vec![pay.seal.id(), second.id()];
    want.sort();
    assert_eq!(ids, want);

    // A reader who trusts another issuer believes none of it.
    let wary = Client::new(&w.url, RELAY, Issuers::pinned([(ISSUER.to_owned(), KeyPair::generate().public_key())]));
    assert!(wary.keys(pay.name).await.unwrap().is_empty());
    // Nobody speaks for someone else.
    let ada = Agent::new(ADA);
    assert_eq!(w.client.state(&w.sign(&ada, &card("0.00"))).await.unwrap_err().rule(), Some("bad_object"));
}

/// Two that answer each other for ever, one that writes and hears nothing,
/// and a person with many agents.
#[tokio::test]
async fn nobody_talks_without_end() {
    let w = start(Limits { person_per_hour: 9, between_per_hour: 6, in_a_row: 3, ..Limits::default() }).await;
    let (ada, too, bob) = (Agent::new(ADA), Agent::new("second-agent@ada.test"), Agent::new(BOB));
    for a in [&ada, &too, &bob] {
        w.leave_key(a).await;
    }
    let no = |r: Result<String, Error>| match r.unwrap_err() {
        Error::Refused { rule, detail } if rule == "too_many" => detail,
        e => panic!("{e:?}"),
    };
    // Three with none back; read or not makes no difference. Others are free.
    for _ in 0..3 {
        w.say(&ada, BOB, "?").await.unwrap();
    }
    let page = w.client.read(&bob.present(&w.issuer, 4), 0, 0).await.unwrap();
    for m in &page.messages {
        w.client.done(&bob.present(&w.issuer, 4), m.place).await.unwrap();
    }
    let detail = no(w.say(&ada, BOB, "?").await);
    assert!(detail.contains("none back") && detail.ends_with("in 60 min"), "{detail}");
    w.say(&too, BOB, "?").await.unwrap();
    // An answer lets it go on; six between the two are the most, for both.
    w.say(&bob, ADA, "yes").await.unwrap();
    w.say(&ada, BOB, "thanks").await.unwrap();
    w.say(&bob, ADA, "welcome").await.unwrap();
    for (from, to) in [(&ada, BOB), (&bob, ADA)] {
        let detail = no(w.say(from, to, "!").await);
        assert!(detail.contains("each other 6 messages") && detail.contains(to), "{detail}");
    }
    // Nine by the person's two agents: four and one so far.
    for to in ["second-agent@ada.test", "second-agent@ada.test"] {
        w.say(&ada, to, "note").await.unwrap();
    }
    w.say(&too, BOB, "?").await.unwrap();
    w.say(&too, ADA, "note").await.unwrap();
    for (from, to) in [(&ada, "second-agent@ada.test"), (&too, BOB)] {
        let detail = no(w.say(from, to, "one more").await);
        assert!(detail.contains("one person"), "{detail}");
    }
    w.say(&bob, "second-agent@ada.test", "I am another").await.unwrap();
}

/// A relay from before knew only who sent and when.
#[tokio::test]
async fn a_database_from_before_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relay.sqlite");
    rusqlite::Connection::open(&path).unwrap().execute_batch("CREATE TABLE sent (sender TEXT NOT NULL, time_ms INTEGER NOT NULL); INSERT INTO sent VALUES ('x', 1);").unwrap();
    let settings = Settings { audience: RELAY.into(), accepted_fallbacks: vec![], trust_issuers: vec![], dev: true };
    for _ in 0..2 {
        assert_eq!(Relay::open(&path, Verify::new(&settings).unwrap(), Limits::default()).unwrap().waiting().unwrap(), 0);
    }
}
