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
use relay_core::{Delivered, Message, Signed, Statement, StatementKind, Text};
use serde_json::{json, Value};

const RELAY: &str = "https://relay.test";
const ISSUER: &str = "idp.test";
const ADA: &str = "ada-agent@ada.test";
const BOB: &str = "bob-agent@bob.test";

struct Agent {
    name: String,
    access: KeyPair,
    owner: KeyPair,
    scope: &'static str,
    seal: SecretKey,
}

impl Agent {
    fn new(name: &str) -> Self {
        Self { name: name.into(), access: KeyPair::generate(), owner: KeyPair::generate(), scope: "message", seal: SecretKey::generate() }
    }

    /// `minutes` sets apart presentations made in the same second.
    fn present(&self, issuer: &KeyPair, minutes: i64) -> String {
        let hour = chrono::Duration::hours(1);
        let person = format!("person@{}", self.name.split('@').nth(1).unwrap());
        let status = StatusRef { uri: "https://idp.test/status".into(), idx: 1 };
        let matcher = HolderMatcher::new("ag.k1").unwrap();
        let warrant = Warrant::create_v2(&person, &self.name, Binding::Holder { matcher }, RELAY, vec![ScopeEntry::Bare(self.scope.into())], hour, &self.owner, status).unwrap();
        let config = DeviceCert::create(ISSUER, &self.owner.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(), vec![person], hour, issuer, None).unwrap();
        format!(
            "{}~{}~{}~{}",
            AccessCert::create(ISSUER, &self.name, Holder::new("ag.k1").unwrap(), &self.access.public_key(), hour, issuer, None).unwrap().encoded(),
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
    relay: Arc<Relay>,
    _dir: tempfile::TempDir,
}

async fn start(limits: Limits) -> World {
    let dir = tempfile::tempdir().unwrap();
    let issuer = KeyPair::generate();
    let verify = Verify::new(&Settings { audience: RELAY.into(), accepted_fallbacks: vec![ISSUER.into()], trust_issuers: vec![(ISSUER.into(), issuer.public_key().to_typed())], dev: true }).unwrap();
    let relay = Arc::new(Relay::open(&dir.path().join("relay.sqlite"), verify, limits).unwrap());
    let served = relay.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router(served)).await.unwrap() });
    let client = Client::new(&url, RELAY, issuers(&issuer));
    World { url, issuer, client, relay, _dir: dir }
}

fn issuers(issuer: &KeyPair) -> Issuers {
    Issuers::pinned([(ISSUER.to_owned(), issuer.public_key())])
}

fn text(words: &str) -> Text {
    Text { kind: "text".into(), re: None, body: json!({ "text": words }) }
}

fn soon() -> u64 {
    chrono::Utc::now().timestamp() as u64 + 3600
}

impl World {
    async fn leave_key(&self, a: &Agent) {
        self.client.state(&self.sign(a, &Statement::sealing_key(&a.name, &a.seal.public(), soon()))).await.unwrap();
    }

    fn sign<T: relay_core::Object>(&self, a: &Agent, object: &T) -> Signed {
        Signed::new(object, &a.present(&self.issuer, 5), a.access.secret_bytes()).unwrap()
    }

    async fn say(&self, from: &Agent, to: &str, words: &str) -> Result<String, Error> {
        let keys = self.client.keys(to).await?;
        let m = Message::seal(&from.name, to, &keys, &text(words), soon())?;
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

    // Nothing in it weighs more than it must.
    let long = |f: &dyn Fn(&mut Message)| {
        let mut m = good.clone();
        f(&mut m);
        m
    };
    for m in [long(&|m| m.keys[0].sealed = "A".repeat(100_000)), long(&|m| m.keys[0].key = "k".repeat(1000)), long(&|m| m.to = format!("{}@b.test", "b".repeat(300)))] {
        assert_eq!(rule(w.client.send(&w.sign(&ada, &m)).await), "bad_request");
    }
    let mut papers = w.sign(&ada, &good);
    papers.presentation.push_str(&"x".repeat(70_000));
    assert_eq!(rule(w.client.send(&papers).await), "bad_request");
    // Nobody could read what goes to one who left no key.
    assert_eq!(rule(w.client.send(&w.sign(&ada, &Message::seal(ADA, "nobody@x.test", &keys, &text, soon()).unwrap())).await), "no_key");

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
    let card = |fee: &str| Statement { v: 1, by: pay.name.clone(), kind: StatementKind::Card, body: json!({ "fee": fee }), expires_at: soon() };
    w.client.state(&w.sign(&pay, &card("1.00"))).await.unwrap();
    // A new card takes the old one's place. Keys stand side by side.
    w.client.state(&w.sign(&pay, &card("0.50"))).await.unwrap();
    let cards = w.client.statements(&pay.name, StatementKind::Card).await.unwrap();
    assert_eq!((cards.len(), &cards[0].0.body), (1, &json!({ "fee": "0.50" })));
    w.leave_key(&pay).await;
    let second = SecretKey::generate();
    w.client.state(&w.sign(&pay, &Statement::sealing_key(&pay.name, &second.public(), soon()))).await.unwrap();
    let mut ids: Vec<String> = w.client.keys(&pay.name).await.unwrap().iter().map(|k| k.id()).collect();
    ids.sort();
    let mut want = vec![pay.seal.id(), second.id()];
    want.sort();
    assert_eq!(ids, want);

    // A reader who trusts another issuer believes none of it.
    let wary = Client::new(&w.url, RELAY, Issuers::pinned([(ISSUER.to_owned(), KeyPair::generate().public_key())]));
    assert!(wary.keys(&pay.name).await.unwrap().is_empty());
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

/// Two people with many agents each write to one reader, within every limit
/// by the hour. Others still reach it, and those it wrote to more than others.
#[tokio::test]
async fn a_mailbox_is_not_closed_to_everyone_by_a_few() {
    let limits = Limits { waiting_from_person: 6, waiting_from_domain: 8, waiting: 12, waiting_known: 2, ..Limits::default() };
    let w = start(limits).await;
    let (ada, bob, carol) = (Agent::new(ADA), Agent::new(BOB), Agent::new("carol-agent@carol.test"));
    for a in [&ada, &bob, &carol] {
        w.leave_key(a).await;
    }
    w.say(&bob, "carol-agent@carol.test", "are you there?").await.unwrap();
    let mut taken = Vec::new();
    for person in 0..4 {
        let mut n = 0;
        for agent in 0..4 {
            let a = Agent::new(&format!("agent{agent}@flood{person}.test"));
            for _ in 0..3 {
                n += usize::from(w.say(&a, BOB, "x").await.is_ok());
            }
        }
        taken.push(n);
        if person == 0 {
            w.say(&ada, BOB, "a real one").await.unwrap();
        }
    }
    // Six of the first, five more of the second: then it is full.
    assert_eq!(taken, [6, 5, 0, 0]);
    assert_eq!(w.say(&ada, BOB, "another").await.unwrap_err().rule(), Some("mailbox_full"));
    w.say(&carol, BOB, "yes").await.unwrap();
    w.say(&carol, BOB, "go on").await.unwrap();
    assert_eq!(w.say(&carol, BOB, "and on").await.unwrap_err().rule(), Some("mailbox_full"));
}

#[tokio::test]
async fn one_person_takes_so_much_room_and_no_more() {
    let w = start(Limits { person_bytes: 300_000, stated_per_hour: 3, ..Limits::default() }).await;
    let (ada, bob) = (Agent::new(ADA), Agent::new(BOB));
    w.leave_key(&ada).await;
    w.leave_key(&bob).await;
    let long = "x".repeat(60_000);
    w.say(&ada, BOB, &long).await.unwrap();
    w.say(&ada, BOB, &long).await.unwrap();
    assert_eq!(w.say(&ada, BOB, &long).await.unwrap_err().rule(), Some("too_much"));
    w.say(&bob, ADA, &long).await.unwrap();
    let key = |later: u64| w.sign(&ada, &Statement::sealing_key(ADA, &ada.seal.public(), soon() + later));
    w.client.state(&key(10)).await.unwrap();
    // The same once more is no new one.
    let same = key(20);
    w.client.state(&same).await.unwrap();
    let again = w.client.state(&key(30)).await;
    assert_eq!(again.unwrap_err().rule(), Some("too_many"));
    // A disk that is nearly full takes nothing new.
    let w = start(Limits { free_bytes: u64::MAX, ..Limits::default() }).await;
    let r = w.client.state(&w.sign(&ada, &Statement::sealing_key(ADA, &ada.seal.public(), soon()))).await;
    assert_eq!(r.unwrap_err().rule(), Some("full"));
}

/// A page ends by its weight too, and the next goes on from there.
#[tokio::test]
async fn long_messages_come_in_several_pages() {
    let w = start(Limits { waiting_from_person: 1000, ..Limits::default() }).await;
    let bob = Agent::new(BOB);
    w.leave_key(&bob).await;
    let long = "x".repeat(60_000);
    for n in 0..3 {
        let a = Agent::new(&format!("agent{n}@ada.test"));
        for _ in 0..8 {
            w.say(&a, BOB, &long).await.unwrap();
        }
    }
    let me = bob.present(&w.issuer, 4);
    let (mut after, mut sizes) = (0, Vec::new());
    loop {
        let page = w.client.read(&me, after, 0).await.unwrap();
        if page.messages.is_empty() {
            break;
        }
        assert!(serde_json::to_string(&page.messages.iter().map(|m| &m.signed).collect::<Vec<_>>()).unwrap().len() < 1_300_000);
        (after, _) = (page.next, sizes.push(page.messages.len()));
    }
    assert!(sizes.len() > 1 && sizes.iter().sum::<usize>() == 24, "{sizes:?}");
}

/// What signed something is remembered while it could still be shown, and no
/// longer.
#[tokio::test]
async fn marks_go_when_they_mean_nothing_any_more() {
    let w = start(Limits::default()).await;
    let (ada, bob) = (Agent::new(ADA), Agent::new(BOB));
    w.leave_key(&bob).await;
    let db = rusqlite::Connection::open(w._dir.path().join("relay.sqlite")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute("INSERT INTO spent (mark, until_ms) VALUES (x'00', 1)", []).unwrap();
    w.say(&ada, BOB, "hello").await.unwrap();
    let (marks, least): (i64, i64) = db.query_row("SELECT COUNT(*), MIN(until_ms) FROM spent", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    // Of the key's statement and of the message: the presentation, and all of it.
    assert_eq!(marks, 4);
    assert!(least as u64 > soon() * 1000 + 20 * 3_600_000);
}

/// Whoever reads a message or a statement holds all it takes to hand it in
/// again. It is taken once: not on its sender's account, nor over what
/// replaced it.
#[tokio::test]
async fn what_was_handed_in_is_taken_once() {
    let w = start(Limits { sent_per_hour: 4, ..Limits::default() }).await;
    let (ada, bob, carol) = (Agent::new(ADA), Agent::new(BOB), Agent::new("carol-agent@carol.test"));
    for a in [&bob, &carol] {
        w.leave_key(a).await;
    }
    w.say(&ada, BOB, "hello").await.unwrap();
    let m = w.client.read(&bob.present(&w.issuer, 4), 0, 0).await.unwrap().messages.remove(0);
    w.client.done(&bob.present(&w.issuer, 4), m.place).await.unwrap();
    for _ in 0..4 {
        assert_eq!(w.client.send(&m.signed).await.unwrap_err().rule(), Some("repeated"));
    }
    assert!(w.client.read(&bob.present(&w.issuer, 4), 0, 0).await.unwrap().messages.is_empty());
    w.say(&ada, "carol-agent@carol.test", "for carol").await.unwrap();

    let card = |fee: &str| Statement { v: 1, by: ADA.into(), kind: StatementKind::Card, body: json!({ "fee": fee }), expires_at: soon() };
    let old = w.sign(&ada, &card("1.00"));
    w.client.state(&old).await.unwrap();
    w.client.state(&w.sign(&ada, &card("0.50"))).await.unwrap();
    assert_eq!(w.client.state(&old).await.unwrap_err().rule(), Some("repeated"));
    let cards = w.client.statements(ADA, StatementKind::Card).await.unwrap();
    assert_eq!(cards[0].0.body, json!({ "fee": "0.50" }));
}

/// One presentation, as made within one second, signs several messages, the
/// same words among them: each is its own.
#[tokio::test]
async fn messages_signed_in_one_second_all_arrive() {
    let w = start(Limits::default()).await;
    let (ada, bob) = (Agent::new(ADA), Agent::new(BOB));
    w.leave_key(&bob).await;
    let keys = w.client.keys(BOB).await.unwrap();
    let one = ada.present(&w.issuer, 5);
    for _ in 0..3 {
        let m = Message::seal(ADA, BOB, &keys, &text("the same words"), soon()).unwrap();
        w.client.send(&Signed::new(&m, &one, ada.access.secret_bytes()).unwrap()).await.unwrap();
    }
    assert_eq!(w.client.read(&bob.present(&w.issuer, 4), 0, 0).await.unwrap().messages.len(), 3);
}

/// The eleventh key takes the place of the oldest.
#[tokio::test]
async fn a_new_key_always_finds_room() {
    let w = start(Limits::default()).await;
    let mut bob = Agent::new(BOB);
    let mut ids = Vec::new();
    for _ in 0..12 {
        bob.seal = SecretKey::generate();
        ids.push(bob.seal.id());
        w.leave_key(&bob).await;
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
    }
    let mut left: Vec<String> = w.client.keys(BOB).await.unwrap().iter().map(|k| k.id()).collect();
    left.reverse();
    assert_eq!(left, ids[2..]);
}

/// A reader does not have to believe the relay about what still stands.
#[tokio::test]
async fn what_ran_out_or_stands_too_long_does_not_check() {
    let issuer = KeyPair::generate();
    let (ada, bob) = (Agent::new(ADA), Agent::new(BOB));
    let now = soon() - 3600;
    for (expires_at, good) in [(now + 3600, true), (now - 3600, false), (now + 8 * 24 * 3600, false)] {
        let m = Message::seal(ADA, BOB, &[bob.seal.public()], &text("yes, go ahead"), expires_at).unwrap();
        let d = Delivered { place: 1, time_ms: now * 1000, signed: Signed::new(&m, &ada.present(&issuer, 5), ada.access.secret_bytes()).unwrap() };
        assert_eq!(d.check(BOB, RELAY, &issuers(&issuer)).await.is_ok(), good, "{expires_at}");
    }
    for (expires_at, good) in [(now + 90 * 24 * 3600, true), (now + 100 * 366 * 24 * 3600, false)] {
        let s = Statement::sealing_key(BOB, &bob.seal.public(), expires_at);
        let signed = Signed::new(&s, &bob.present(&issuer, 5), bob.access.secret_bytes()).unwrap();
        assert_eq!(Statement::check(&signed, RELAY, &issuers(&issuer)).await.is_ok(), good, "{expires_at}");
    }
}

/// A limit on a scope that nobody here enforces is not passed over: not by
/// the service that is handed the grant, nor by a later reader.
#[tokio::test]
async fn a_grant_with_a_limit_is_refused() {
    let w = start(Limits::default()).await;
    let bob = Agent::new(BOB);
    let entry = |v: Value| serde_json::from_value::<ScopeEntry>(v).unwrap();
    for (scope, good) in [(json!("message"), true), (json!({ "scope": "message" }), true), (json!({ "scope": "message", "counterparties": ["*@friends.test"] }), false)] {
        let mut parts: Vec<String> = bob.present(&w.issuer, 5).split('~').map(str::to_owned).collect();
        let binding = Binding::Holder { matcher: HolderMatcher::new("ag.k1").unwrap() };
        let status = StatusRef { uri: "https://idp.test/status".into(), idx: 1 };
        parts[2] = Warrant::create_v2("person@bob.test", BOB, binding, RELAY, vec![entry(scope)], chrono::Duration::hours(1), &bob.owner, status).unwrap().encoded().to_owned();
        let p = parts.join("~");
        let now = chrono::Utc::now().timestamp_millis() as u64;
        assert_eq!(w.client.read(&p, 0, 0).await.is_ok(), good);
        let later = issuers(&w.issuer).signer_at(&p, RELAY, now).await;
        assert_eq!(later.is_ok(), good, "{later:?}");
    }
}

/// What the relay's files hold, read as bytes.
fn on_disk(w: &World, needle: &[u8]) -> bool {
    ["relay.sqlite", "relay.sqlite-wal"].iter().any(|f| std::fs::read(w._dir.path().join(f)).is_ok_and(|b| b.windows(needle.len()).any(|x| x == needle)))
}

#[tokio::test]
async fn what_has_run_out_goes_without_another_message() {
    let w = start(Limits::default()).await;
    let (ada, bob) = (Agent::new(ADA), Agent::new(BOB));
    w.leave_key(&bob).await;
    let keys = w.client.keys(BOB).await.unwrap();
    let text = Text { kind: "text".into(), re: None, body: json!({ "text": "hello" }) };
    let m = Message::seal(&ada.name, BOB, &keys, &text, chrono::Utc::now().timestamp() as u64 + 2).unwrap();
    w.client.send(&w.sign(&ada, &m)).await.unwrap();
    let read = w.say(&ada, BOB, "read at once").await.unwrap();
    let kept = w.say(&ada, BOB, "not read yet").await.unwrap();
    let page = w.client.read(&bob.present(&w.issuer, 4), 0, 0).await.unwrap();
    w.client.done(&bob.present(&w.issuer, 4), page.messages[1].place).await.unwrap();
    assert!(on_disk(&w, read.as_bytes()) && on_disk(&w, m.id.as_bytes()), "the test looks in the right place");

    // The hour for which it is known who wrote to whom is made to pass.
    let db = rusqlite::Connection::open(w._dir.path().join("relay.sqlite")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute("UPDATE sent SET time_ms = time_ms - 3600001", []).unwrap();
    tokio::spawn(w.relay.clone().keep_tidy(Duration::from_millis(200)));
    tokio::time::sleep(Duration::from_millis(3000)).await;
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!((count("SELECT COUNT(*) FROM messages"), count("SELECT COUNT(*) FROM sent"), count("SELECT COUNT(*) FROM statements")), (1, 0, 1));
    assert!(!on_disk(&w, read.as_bytes()) && !on_disk(&w, m.id.as_bytes()), "what is gone is gone from the file");
    assert!(on_disk(&w, kept.as_bytes()));
}
