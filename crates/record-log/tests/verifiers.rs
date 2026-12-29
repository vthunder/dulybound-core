//! What `record-client` believes of a record that lies, and the Rust and
//! JavaScript verifiers on the same input.

use axum::Router;
use base64::prelude::*;
use record_client::Client;
use record_core::keys::key;
use record_core::signed::{content_hash, Signed};
use record_core::tags::{commitment, entry_tag};
use record_core::{line, Line, Trust};
use record_log::log::Log;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn fixture() -> Value {
    serde_json::from_str(include_str!("../../../js/test/fixtures/deal.json")).unwrap()
}

/// A record that gives `answer` for a deal or an entry, and a gate whose copy
/// of the log has the lines of the fixture's whole deal.
async fn lying(answer: String) -> String {
    let f = fixture();
    let lines: Vec<Value> = f["view"]["entries"].as_array().unwrap().iter().map(|e| json!({ "index": e["index"], "placed_ms": 1, "line": e["receipt"]["line"] })).collect();
    let time = f["view"]["time_ms"].clone();
    let find = move |body: String| {
        let (lines, time) = (lines.clone(), time.clone());
        async move {
            let q: Value = serde_json::from_str(&body).unwrap();
            let bytes = |v: &Value| -> [u8; 32] { hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap() };
            let tags: Vec<[u8; 32]> = q["tags"].as_array().unwrap().iter().map(bytes).collect();
            let has = |l: &&Value| tags.iter().any(|t| BASE64_STANDARD.decode(l["line"].as_str().unwrap()).unwrap()[9..41] == *t);
            let found = json!({ "asked": record_core::find::asked(&bytes(&q["nonce"]), &tags), "time_ms": time, "size": 100, "pauses": 0, "lines": lines.iter().filter(has).collect::<Vec<_>>() });
            json!({ "answer": found.to_string(), "signature": "" }).to_string()
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().route("/v1/find", axum::routing::post(find)).fallback(move || {
        let a = answer.clone();
        async move { a }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

async fn client(answer: &Value, keys: &Value) -> Client {
    let url = lying(answer.to_string()).await;
    Client::new(&url, Trust::new(keys["log"].as_str().unwrap(), &[]).unwrap()).with_gate(&url)
}

/// The fixture's deal, read as it is: the control of those below.
#[tokio::test]
async fn a_whole_deal_is_read_as_one() {
    let f = fixture();
    let view = client(&f["view"], &f["keys"]).await.deal("p", f["view"]["id"].as_str().unwrap(), &[]).await.unwrap();
    assert!(view.whole && view.entries.len() == 6);
}

fn dispute(deal: &str) -> Signed {
    let entry = json!({ "v": 1, "kind": "dispute", "deal": deal, "by": "buyer-agent@buyer.test", "body": { "note": "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" } });
    Signed { entry: BASE64_URL_SAFE_NO_PAD.encode(record_core::deal::canonical(&entry)), presentation: "p".into(), signature: "s".into() }
}

/// a record that will not take a dispute says it did,
/// with the receipt of some other line.
#[tokio::test]
async fn a_receipt_for_another_line_does_not_say_an_entry_was_taken() {
    let f = fixture();
    let id = f["view"]["id"].as_str().unwrap();
    let other = &f["view"]["entries"][1]["receipt"];
    let lie = json!({ "deal": id, "n": 6, "index": 1, "time_ms": 1, "receipt": other, "status": {} });
    let got = client(&lie, &f["keys"]).await.write(&dispute(id), None, &KEY).await;
    assert!(got.is_err(), "believed: {:?}", got.map(|p| (p.n, p.index)));
}

/// or says it did with no receipt at all, which is also
/// what a log answers that the gate has stopped signing for.
#[tokio::test]
async fn an_entry_without_a_receipt_is_not_yet_taken() {
    let f = fixture();
    let id = f["view"]["id"].as_str().unwrap();
    let lie = json!({ "deal": id, "n": 6, "index": 7, "time_ms": 1, "receipt": null, "status": {} });
    let got = client(&lie, &f["keys"]).await.write(&dispute(id), None, &KEY).await;
    assert!(got.is_err(), "believed with no receipt");
}

/// asked for one deal, the record sends another.
#[tokio::test]
async fn a_deal_that_was_not_asked_for_is_not_accepted() {
    let f = fixture();
    let asked = "agr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let got = client(&f["view"], &f["keys"]).await.deal("p", asked, &[]).await;
    assert!(got.is_err(), "asked for {asked}, given {}", got.unwrap().id);
}

/// a deal with its last entries left out, and a state
/// of the record's own making, checks.
#[tokio::test]
async fn a_deal_cut_short_does_not_pass_for_the_whole() {
    let f = fixture();
    let id = f["view"]["id"].as_str().unwrap();
    let mut view = f["view"].clone();
    view["entries"].as_array_mut().unwrap().truncate(4);
    let got = client(&view, &f["keys"]).await.deal("p", id, &[]).await;
    assert!(got.is_err(), "{} of 6 entries, and nothing says so", got.unwrap().entries.len());
}

// Both verifiers -----------------------------------------------------------------

const KEY: [u8; 32] = [4; 32];

/// A log of this deal's entries, each given as the text that is signed, and
/// its private half as text. Nobody's signatures are on them: neither
/// verifier of a deal looks at those.
fn deal_of(dir: &std::path::Path, entries: &[(&str, Option<&str>)], edit: impl Fn(usize, &mut String), times: impl Fn(usize) -> u64) -> (Value, String) {
    let mut log = Log::open(&dir.join("log.sqlite"), &dir.join("public"), key("record.test/log", &[9; 32]).unwrap()).unwrap();
    let body: Value = serde_json::from_str(entries[0].0).unwrap();
    let digest: [u8; 32] = Sha256::digest(record_core::deal::canonical(&body["body"])).into();
    let id = record_core::deal::deal_id(&digest);
    let mut out = Vec::new();
    for (n, (text, private)) in entries.iter().enumerate() {
        let text = text.replace("$DEAL", &id);
        let mut coded = BASE64_URL_SAFE_NO_PAD.encode(&text);
        edit(n, &mut coded);
        let signed = Signed { entry: coded, presentation: "p".into(), signature: "s".into() };
        let public = ["approved", "ended", "paid", "unpaid", "settled", "refunded", "adjudicator", "opened", "ruling"].iter().any(|k| text.contains(&format!("\"kind\":\"{k}\"")));
        let (kind, hash) = if public { (line::Kind::Public, record_core::public::line_hash(&signed)) } else { (line::Kind::Entry, commitment(&KEY, &signed.bytes())) };
        let l = Line { kind, time_ms: times(n), tag: entry_tag(&KEY, &digest, n as u64), hash };
        log.append(&[l]).unwrap();
        out.push((signed, private.map(str::to_owned), l));
    }
    let size = log.sign_state(1_797_541_861_000).unwrap().size;
    log.publish(size, &[]).unwrap();
    let keys = json!({ "log": log.verifier_key(), "countersigners": [] });
    let deal = serde_json::to_string(&fixture()["view"]["deal"]).unwrap();
    let items: Vec<String> = out
        .iter()
        .enumerate()
        .map(|(n, (signed, private, l))| {
            format!(
                "{{\"n\":{n},\"index\":{n},\"time_ms\":{},\"person\":\"x\",\"signed\":{},\"private\":{},\"receipt\":{}}}",
                l.time_ms,
                serde_json::to_string(signed).unwrap(),
                private.as_deref().unwrap_or("null"),
                serde_json::to_string(&log.receipt(n as u64).unwrap()).unwrap()
            )
        })
        .collect();
    (keys, format!("{{\"id\":\"{id}\",\"key\":\"{}\",\"time_ms\":1,\"deal\":{deal},\"entries\":[{}]}}", BASE64_URL_SAFE_NO_PAD.encode(KEY), items.join(",")))
}

/// P7, "Rust and JavaScript agree".
#[tokio::test]
async fn both_verifiers_say_the_same_of_the_same_deals_and_receipts() {
    let f = fixture();
    let mut cases: Vec<(String, &str, Value, String)> = Vec::new(); // name, what, keys, text

    // The fixture, altered.
    let mut deal = |name: &str, change: &dyn Fn(&mut Value)| {
        let mut v = f["view"].clone();
        change(&mut v);
        cases.push((name.into(), "deal", f["keys"].clone(), v.to_string()));
    };
    deal("as it is", &|_| {});
    deal("a private half on an entry that has none", &|v| v["entries"][3]["private"] = json!({ "note": "the seller owes you a refund" }));
    deal("an extra member in signed", &|v| v["entries"][3]["signed"]["x"] = json!(1));
    deal("the signature's member missing", &|v| { v["entries"][3]["signed"].as_object_mut().unwrap().remove("signature"); });
    deal("time_ms of an entry other than its line's", &|v| v["entries"][3]["time_ms"] = json!(5));
    deal("two entries swapped in the list", &|v| v["entries"].as_array_mut().unwrap().swap(1, 2));
    deal("the last two entries left out", &|v| v["entries"].as_array_mut().unwrap().truncate(4));
    deal("no entries at all", &|v| v["entries"] = json!([]));
    deal("entry 3 without its receipt", &|v| v["entries"][3]["receipt"] = json!(null));
    deal("the private half gone", &|v| v["entries"][0]["private"] = json!(null));
    deal("the deal's key in padded base64url", &|v| v["key"] = json!(format!("{}=", v["key"].as_str().unwrap())));

    let mut receipt = |name: &str, change: &dyn Fn(&mut Value)| {
        let r: Value = serde_json::from_str(include_str!("../../../js/test/fixtures/receipt.json")).unwrap();
        let mut one = r["receipt"].clone();
        change(&mut one);
        cases.push((name.into(), "receipt", r["keys"].clone(), one.to_string()));
    };
    let note = |r: &mut Value, f: &dyn Fn(&str) -> String| r["checkpoint"] = json!(f(r["checkpoint"].as_str().unwrap()));
    receipt("as it is", &|_| {});
    receipt("an extension line in the state, which no signature covers", &|r| note(r, &|c| c.replacen("\n\n", "\nsays anything\n\n", 1)));
    receipt("rubbish after the signatures", &|r| note(r, &|c| format!("{c}rubbish\n")));
    receipt("a line of rubbish among the signatures", &|r| note(r, &|c| c.replacen("\n\n", "\n\nrubbish\n", 1)));
    receipt("no newline at the end", &|r| note(r, &|c| c.trim_end().to_owned()));
    receipt("the gate's signature twice, the second bad", &|r| note(r, &|c| {
        let gate = c.lines().find(|l| l.starts_with("\u{2014} gate")).unwrap();
        let (a, b) = gate.rsplit_once(' ').unwrap();
        let mut blob = BASE64_STANDARD.decode(b).unwrap();
        blob[99] ^= 1;
        format!("{c}{a} {}\n", BASE64_STANDARD.encode(blob))
    }));
    receipt("an unknown signer's line", &|r| note(r, &|c| format!("{c}\u{2014} other.test/x AAAAAAAA\n")));
    receipt("the gate's signature gone", &|r| note(r, &|c| c.lines().filter(|l| !l.starts_with("\u{2014} gate")).map(|l| format!("{l}\n")).collect()));
    receipt("the size with a leading zero", &|r| note(r, &|c| c.replacen("\n5\n", "\n05\n", 1)));
    receipt("the root hash unpadded", &|r| note(r, &|c| c.replacen("=\n\n", "\n\n", 1)));
    receipt("a space in the line's base64", &|r| r["line"] = json!(format!(" {}", r["line"].as_str().unwrap())));
    receipt("a proof hash in base64url", &|r| r["proof"][0] = json!(r["proof"][0].as_str().unwrap().replace('+', "-").replace('/', "_").replace('=', "")));
    receipt("a proof too long", &|r| r["proof"].as_array_mut().unwrap().push(json!(BASE64_STANDARD.encode([0u8; 32]))));
    receipt("a proof too short", &|r| { r["proof"].as_array_mut().unwrap().pop(); });
    receipt("no proof member", &|r| { r.as_object_mut().unwrap().remove("proof"); });
    receipt("the index past the state", &|r| r["index"] = json!(5));
    receipt("the index of another line", &|r| r["index"] = json!(2));
    receipt("the index as text", &|r| r["index"] = json!(r["index"].to_string()));

    // Entries a dishonest record, or an honest one, can have in the log.
    let half = r#"{"salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#;
    let unsalted = r#"{"a":1}"#;
    let hash = |h: &str| content_hash(record_core::deal::canonical(&serde_json::from_str(h).unwrap()).as_bytes());
    let proposal = |h: &str, public: &str| format!(r#"{{"body":{{"private":"{}","public":{public}}},"by":"a@a.test","kind":"proposal","v":1}}"#, hash(h));
    let good = proposal(half, r#"{"parties":{"acceptor":"b@b.test","proposer":"a@a.test"}}"#);
    let after = |text: &str| (text.to_owned(), None::<String>);
    let mut made = |name: &str, first: &str, h: &str, second: Option<(String, Option<String>)>, edit: &dyn Fn(usize, &mut String), times: &dyn Fn(usize) -> u64| {
        let dir = tempfile::tempdir().unwrap();
        let mut all = vec![(first, Some(h))];
        if let Some((t, p)) = &second {
            all.push((t, p.as_deref()));
        }
        let (keys, text) = deal_of(dir.path(), &all, edit, times);
        cases.push((name.into(), "deal", keys, text));
    };
    let (same, up) = (|_: usize, _: &mut String| {}, |n: usize| 1_797_541_860_000 + n as u64);
    let delivery = |body: &str| Some(after(&format!(r#"{{"body":{body},"by":"b@b.test","deal":"$DEAL","kind":"delivery","v":1}}"#)));
    made("made: a proposal and a delivery", &good, half, delivery(r#"{"commitment":"x"}"#), &same, &up);
    made("made: a whole number past 2^53", &good, half, delivery(r#"{"commitment":"x","manifest":{"bytes":9007199254740993}}"#), &same, &up);
    made("made: 1e15 and more as a float", &good, half, delivery(r#"{"commitment":"x","manifest":{"n":1e15}}"#), &same, &up);
    made("made: 1e+21", &good, half, delivery(r#"{"commitment":"x","manifest":{"n":1e+21}}"#), &same, &up);
    made("made: 0.00001", &good, half, delivery(r#"{"commitment":"x","manifest":{"n":0.00001}}"#), &same, &up);
    made("made: 0.0000001 (1e-7)", &good, half, delivery(r#"{"commitment":"x","manifest":{"n":1e-7}}"#), &same, &up);
    made("made: keys above and below the surrogates, by code point", &good, half, delivery("{\"commitment\":\"x\",\"manifest\":{\"\u{fb01}\":1,\"\u{1f600}\":2}}"), &same, &up);
    made("made: keys above and below the surrogates, by UTF-16", &good, half, delivery("{\"commitment\":\"x\",\"manifest\":{\"\u{1f600}\":2,\"\u{fb01}\":1}}"), &same, &up);
    made("made: a key __proto__", &good, half, delivery(r#"{"__proto__":{"a":1},"commitment":"x"}"#), &same, &up);
    made("made: deep nesting", &good, half, delivery(&format!(r#"{{"commitment":"x","manifest":{}{}}}"#, "[".repeat(200), "]".repeat(200))), &same, &up);
    made("made: a kind nobody knows", &good, half, Some(after(r#"{"body":{},"by":"b@b.test","deal":"$DEAL","kind":"refund_owed","v":1}"#)), &same, &up);
    made("made: a member nobody knows", &good, half, Some(after(r#"{"body":{},"by":"b@b.test","deal":"$DEAL","kind":"acceptance","v":1,"x":1}"#)), &same, &up);
    made("made: v 2", &good, half, Some(after(r#"{"body":{},"by":"b@b.test","deal":"$DEAL","kind":"acceptance","v":2}"#)), &same, &up);
    made("made: no body", &good, half, Some(after(r#"{"by":"b@b.test","deal":"$DEAL","kind":"acceptance","v":1}"#)), &same, &up);
    made("made: body null", &good, half, Some(after(r#"{"body":null,"by":"b@b.test","deal":"$DEAL","kind":"acceptance","v":1}"#)), &same, &up);
    made("made: by a number", &good, half, Some(after(r#"{"body":{},"by":7,"deal":"$DEAL","kind":"acceptance","v":1}"#)), &same, &up);
    made("made: an acceptance with terms in it", &good, half, Some(after(r#"{"body":{"price":"1.00"},"by":"b@b.test","deal":"$DEAL","kind":"acceptance","v":1}"#)), &same, &up);
    made("made: a proposal with a third party", &proposal(half, r#"{"parties":{"acceptor":"b@b.test","proposer":"a@a.test","x":"c@c.test"}}"#), half, None, &same, &up);
    made("made: a private half without salt", &proposal(unsalted, "{}"), unsalted, None, &same, &up);
    made("made: the entry in padded base64", &good, half, delivery(r#"{"commitment":"xy"}"#), &|n, s| if n == 1 { while s.len() % 4 != 0 { s.push('=') } if !s.ends_with('=') { s.push('=') } }, &up);
    made("made: a line's time before the line before it", &good, half, delivery(r#"{"commitment":"x"}"#), &same, &|n| 1_797_541_860_000 - n as u64);

    // JavaScript's word.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("cases.json");
    std::fs::write(&file, serde_json::to_string(&cases).unwrap()).unwrap();
    let script = r#"
import { readFileSync } from "node:fs";
const { Trust, checkDeal } = await import(process.argv[2]);
const out = JSON.parse(readFileSync(process.argv[1] === "[eval]" ? process.argv[3] : process.argv[3], "utf8")).map(([, what, keys, text]) => {
  try {
    const trust = Trust.fromKeys(keys), v = JSON.parse(text);
    if (what === "deal") return `ok ${checkDeal(v, trust).length}`;
    return `ok ${trust.verify(v).index}`;
  } catch (e) { return `no: ${e.message}`.split("\n")[0]; }
});
console.log(JSON.stringify(out));
"#;
    let run = dir.path().join("run.mjs");
    std::fs::write(&run, script).unwrap();
    let js = concat!(env!("CARGO_MANIFEST_DIR"), "/../../js/src/record.mjs");
    let out = std::process::Command::new(node()).arg(&run).arg(js).arg(&file).output().unwrap();
    let said: Vec<String> = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));

    let mut differ = 0;
    for ((name, what, keys, text), js) in cases.iter().zip(&said) {
        let rust = if *what == "deal" {
            let v: Value = serde_json::from_str(text).unwrap();
            let trust = Trust::new(keys["log"].as_str().unwrap(), &[]).unwrap();
            match Client::new("http://none.test", trust).open(v["id"].as_str().unwrap(), &v) {
                Ok(v) => format!("ok {}", v.entries.len()),
                Err(e) => format!("no: {e}"),
            }
        } else {
            let theirs: Vec<&str> = keys["countersigners"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
            let trust = Trust::new(keys["log"].as_str().unwrap(), &theirs).unwrap();
            match serde_json::from_str(text).map_err(|e| e.to_string()).and_then(|r| trust.verify(&r).map_err(|e| e.to_string())) {
                Ok(v) => format!("ok {}", v.index),
                Err(e) => format!("no: {e}"),
            }
        };
        let agree = rust.starts_with("ok") == js.starts_with("ok") && (!rust.starts_with("ok") || rust == *js);
        differ += u32::from(!agree);
        println!("{} {what} | {name} | rust {} | js {}", if agree { "  " } else { "!!" }, rust.chars().take(130).collect::<String>(), js.chars().take(110).collect::<String>());
    }
    assert_eq!(differ, 0, "of {} cases", cases.len());
}

/// and of the same signatures (`signerOf`, `signer`).
#[tokio::test]
async fn both_verifiers_say_the_same_of_who_signed() {
    use browserid_core::device::{AccessCert, AudConstraint, AccessCertClaims, Binding, BindingSet, Constraints, DeviceCert, Holder, HolderMatcher, Purpose, ScopeEntry, Warrant};
    use browserid_core::{Assertion, KeyPair, StatusRef};
    let (issuer, owner, access) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
    let (aud, hour, now) = ("https://record.test", chrono::Duration::hours(1), chrono::Utc::now().timestamp());
    let entry = json!({ "v": 1, "kind": "delivery", "deal": "agr_x", "by": "a@a.test", "body": { "commitment": "x" } });
    let bytes = record_core::deal::canonical(&entry).into_bytes();
    let signature = BASE64_URL_SAFE_NO_PAD.encode(access.sign(&[record_core::signed::CONTEXT, &bytes].concat()));
    struct Case<'a> { name: &'a str, constraints: Option<Constraints>, bindings: BindingSet, iat: i64, person: &'a str, scopes: &'a [&'a str] }
    let holder = |m: &str| Binding::Holder { matcher: HolderMatcher::new(m).unwrap() };
    let limited = Constraints { aud: None, scopes: Some(vec!["record:read".into()]), max_ttl: None, unknown: Default::default() };
    let none = || Constraints { aud: None, scopes: None, max_ttl: None, unknown: Default::default() };
    let only = |a: &str| Constraints { aud: Some(AudConstraint { salt: "AAAA".into(), hashes: vec![AudConstraint::hash_audience("AAAA", a).unwrap()] }), ..none() };
    let plain = |name| Case { name, constraints: None, bindings: holder("ag.k1").into(), iat: now, person: "p@p.test", scopes: &["record:write"] };
    let cases = [
        plain("as it should be"),
        Case { constraints: Some(limited), ..plain("a certificate its issuer limits to reading") },
        Case { constraints: Some(only(aud)), ..plain("a certificate for this address") },
        Case { constraints: Some(only("https://shop.test")), ..plain("a certificate for another address") },
        Case { constraints: Some(Constraints { max_ttl: Some(60), ..none() }), ..plain("a grant for longer than the certificate allows") },
        Case { constraints: Some(Constraints { unknown: [("new".to_owned(), json!(1))].into(), ..none() }), ..plain("a limit nobody knows") },
        Case { bindings: holder("*").into(), ..plain("any holder") },
        Case { bindings: holder("a.*").into(), ..plain("a namespace that is only alike") },
        Case { iat: now + 400, ..plain("a clock too far ahead") },
        Case { iat: now - 1000, ..plain("a signature long over") },
        Case { scopes: &["record:read"], ..plain("a grant to read only") },
        Case { person: "a@a.test", scopes: &[], bindings: vec![holder("ag.k1"), Binding::Requester { origin: "https://shop.test".into() }].into(), ..plain("a grant for requests from one site, with no word of the site") },
        Case { bindings: holder("a*1").into(), ..plain("a holder pattern BrowserID does not have") },
        Case { bindings: holder("ag.*").into(), ..plain("a holder pattern it has") },
        Case { iat: now + 200, ..plain("a clock 200 seconds ahead") },
    ];
    let mut signed = Vec::new();
    for c in &cases {
        let cert = AccessCert::from_claims(AccessCertClaims { typ: "browserid-access-cert-v1".into(), iss: "idp.test".into(), iat: now, exp: now + 3600, identity: "a@a.test".into(), holder: Holder::new("ag.k1").unwrap(), access_key: access.public_key(), status: None, constraints: c.constraints.clone() }, &issuer).unwrap();
        let warrant = Warrant::create_v2(c.person, "a@a.test", c.bindings.clone(), aud, c.scopes.iter().map(|s| ScopeEntry::Bare((*s).into())).collect(), hour, &owner, StatusRef { uri: "https://idp.test/status".into(), idx: 1 }).unwrap();
        let config = DeviceCert::create("idp.test", &owner.public_key(), Purpose::Authorization, Holder::new("br.main").unwrap(), vec![c.person.into()], hour, &issuer, None).unwrap();
        let assertion = Assertion::create_at(aud, None, c.iat, c.iat + 300, &access).unwrap();
        signed.push(Signed { entry: BASE64_URL_SAFE_NO_PAD.encode(&bytes), presentation: format!("{}~{}~{}~{}", cert.encoded(), assertion.encoded(), warrant.encoded(), config.encoded()), signature: signature.clone() });
    }
    let dir = tempfile::tempdir().unwrap();
    let (file, run) = (dir.path().join("signed.json"), dir.path().join("run.mjs"));
    std::fs::write(&file, json!({ "key": issuer.public_key().to_typed(), "at": now as u64 * 1000, "signed": signed }).to_string()).unwrap();
    std::fs::write(&run, r#"
import { readFileSync } from "node:fs";
const { signerOf } = await import(process.argv[2]);
const { key, at, signed } = JSON.parse(readFileSync(process.argv[3], "utf8"));
console.log(JSON.stringify(signed.map((s) => { try { const w = signerOf(s, { audience: "https://record.test", atMs: at, issuerKey: () => key }); return `ok ${w.actor} for ${w.person}`; } catch (e) { return `no: ${e.message}`; } })));
"#).unwrap();
    let js = concat!(env!("CARGO_MANIFEST_DIR"), "/../../js/src/record.mjs");
    let out = std::process::Command::new(node()).arg(&run).arg(js).arg(&file).output().unwrap();
    let said: Vec<String> = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    let issuers = dulybound_identity::Issuers::pinned([("idp.test".to_owned(), issuer.public_key())]);
    let mut differ = 0;
    for ((c, s), js) in cases.iter().zip(&signed).zip(&said) {
        let rust = match record_client::signer(s, aud, now as u64 * 1000, &issuers).await {
            Ok(w) => format!("ok {} for {}", w.actor, w.person),
            Err(e) => format!("no: {e}"),
        };
        let agree = rust == *js || (rust.starts_with("no") && js.starts_with("no"));
        differ += u32::from(!agree);
        println!("{} {} | rust {rust} | js {js}", if agree { "  " } else { "!!" }, c.name);
    }
    assert_eq!(differ, 0, "of {} cases", cases.len());
}

/// Not a finding by itself: one character changed at random in each part of a
/// receipt, 3000 times. Neither verifier may give another line, index or size.
#[tokio::test]
#[ignore = "a search"]
async fn random_changes_to_a_receipt() {
    let f: Value = serde_json::from_str(include_str!("../../../js/test/fixtures/receipt.json")).unwrap();
    let theirs: Vec<&str> = f["keys"]["countersigners"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    let trust = Trust::new(f["keys"]["log"].as_str().unwrap(), &theirs).unwrap();
    let good = trust.verify(&serde_json::from_value(f["receipt"].clone()).unwrap()).unwrap();
    let mut made = Vec::new();
    for i in 0..3000u32 {
        let mut r = f["receipt"].clone();
        let part = if i % 3 == 0 { "/line".to_owned() } else if i % 3 == 1 { format!("/proof/{}", rand::random::<u32>() as usize % r["proof"].as_array().unwrap().len()) } else { "/checkpoint".into() };
        let text = r.pointer(&part).unwrap().as_str().unwrap().to_owned();
        let mut chars: Vec<char> = text.chars().collect();
        // Half of the changes to a state are to its text, not the signatures.
        let span = if part == "/checkpoint" && i % 2 == 0 { text.find("\n\n").unwrap() + 3 } else { chars.len() };
        let at = rand::random::<u32>() as usize % span;
        let c = ['A', '=', '\n', ' ', '0', '-', '+', '\r', 'z', '\u{2014}', '\u{85}'][rand::random::<u32>() as usize % 11];
        match rand::random::<u32>() % 3 { 0 => chars[at] = c, 1 => chars.insert(at, c), _ => { chars.remove(at); } }
        *r.pointer_mut(&part).unwrap() = json!(chars.into_iter().collect::<String>());
        made.push(r);
    }
    let dir = tempfile::tempdir().unwrap();
    let (file, run) = (dir.path().join("r.json"), dir.path().join("run.mjs"));
    std::fs::write(&file, json!({ "keys": f["keys"], "made": made }).to_string()).unwrap();
    std::fs::write(&run, r#"
import { readFileSync } from "node:fs";
const { Trust } = await import(process.argv[2]);
const { keys, made } = JSON.parse(readFileSync(process.argv[3], "utf8"));
const trust = Trust.fromKeys(keys);
console.log(JSON.stringify(made.map((r) => { try { const v = trust.verify(r); return `${v.index} ${v.stateSize} ${v.line.bytes.toString("hex")}`; } catch { return ""; } })));
"#).unwrap();
    let out = std::process::Command::new(node()).arg(&run).arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../../js/src/record.mjs")).arg(&file).output().unwrap();
    let said: Vec<String> = serde_json::from_slice(&out.stdout).unwrap();
    let want = format!("{} {} {}", good.index, good.state_size, hex::encode(good.line.to_bytes()));
    let (mut both, mut rust_only, mut js_only) = (0, 0, 0);
    for (r, js) in made.iter().zip(&said) {
        let rust = serde_json::from_value(r.clone()).ok().and_then(|r| trust.verify(&r).ok()).map(|v| format!("{} {} {}", v.index, v.state_size, hex::encode(v.line.to_bytes()))).unwrap_or_default();
        for v in [&rust, js] {
            assert!(v.is_empty() || *v == want, "a changed receipt says something else: {v}");
        }
        both += u32::from(!rust.is_empty() && !js.is_empty());
        rust_only += u32::from(!rust.is_empty() && js.is_empty());
        js_only += u32::from(rust.is_empty() && !js.is_empty());
    }
    println!("accepted by both {both}, by Rust alone {rust_only}, by JavaScript alone {js_only}, of {}", made.len());
}

/// Node, 24.7 or later, on the path or where Homebrew puts it.
fn node() -> &'static str {
    if std::process::Command::new("node").arg("-v").output().is_ok() { "node" } else { "/opt/homebrew/bin/node" }
}
