// Against fixtures the Rust tests write (RECORD_WRITE_FIXTURE): a deal read
// from the service, and a receipt countersigned by a gate. What Rust signs
// and commits to, JavaScript must check the same way.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Record, Trust, checkDeal, parseLine, entryTag, stampTag, commitment, dealId, entryBytes, canonical, signEntry, checkPublic, halves, privateHash, noteBytes, noteText, RecordError } from "../src/record.mjs";

const fixture = (name) => JSON.parse(readFileSync(new URL(`./fixtures/${name}.json`, import.meta.url), "utf8"));
const code = (fn) => { try { fn(); } catch (e) { assert.ok(e instanceof RecordError, String(e)); return e.code; } return "ok"; };
const clone = (v) => JSON.parse(JSON.stringify(v));

test("a deal from the store checks against the log, entry by entry", () => {
  const { keys, view } = fixture("deal");
  const trust = Trust.fromKeys(keys);
  const entries = checkDeal(view, trust);
  assert.deepEqual(entries.map((e) => e.kind), ["proposal", "acceptance", "approved", "delivery", "acknowledgement", "paid"]);
  assert.deepEqual(entries.map((e) => e.n), [0, 1, 2, 3, 4, 5]);
  assert.equal(dealId(entries[0].entry), view.id);
  assert.equal(entries[3].body.commitment, "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");
  // The same lines, from the deal's key alone.
  const key = Buffer.from(view.key, "base64url");
  for (const e of entries) {
    const line = parseLine(Buffer.from(view.entries[e.n].receipt.line, "base64"));
    assert.ok(line.tag.equals(entryTag(key, view.id, e.n)));
    assert.ok(!line.tag.equals(stampTag(key, view.id, e.n)));
    assert.ok(line.hash.equals(commitment(key, Buffer.from(canonical(e.signed)))) !== ["approved", "paid"].includes(e.kind));
  }
  assert.equal(entries[0].private.price.amount, "5.00");
});

test("a deal that was tampered with does not check", () => {
  const { keys, view } = fixture("deal");
  const trust = Trust.fromKeys(keys);

  // An entry left out, or put in another place.
  let v = clone(view);
  v.entries.splice(2, 1);
  assert.equal(code(() => checkDeal(v, trust)), "gap");
  v = clone(view);
  [v.entries[1].signed, v.entries[2].signed] = [v.entries[2].signed, v.entries[1].signed];
  assert.equal(code(() => checkDeal(v, trust)), "mismatch");

  // Content changed after the fact: another signed entry under the same receipt.
  v = clone(view);
  v.entries[3].signed.signature = v.entries[4].signed.signature;
  assert.equal(code(() => checkDeal(v, trust)), "mismatch");

  // A price changed in the private half, which the signed entry only hashes.
  v = clone(view);
  v.entries[0].private.price.amount = "4.00";
  assert.equal(code(() => checkDeal(v, trust)), "mismatch");

  // A receipt for another line, a proof that leads elsewhere, another deal's key.
  v = clone(view);
  v.entries[1].receipt = v.entries[2].receipt;
  assert.equal(code(() => checkDeal(v, trust)), "mismatch");
  v = clone(view);
  v.entries[5].receipt.index -= 1;
  assert.equal(code(() => checkDeal(v, trust)), "proof");
  v = clone(view);
  v.key = Buffer.alloc(32, 1).toString("base64url");
  assert.equal(code(() => checkDeal(v, trust)), "mismatch");
});

test("a state counts only with every signature asked for", () => {
  const { keys, receipt } = fixture("receipt");
  assert.equal(keys.countersigners.length, 1);
  const trust = Trust.fromKeys(keys);
  const checked = trust.verify(receipt);
  assert.equal(checked.line.kind, "stamped");
  assert.deepEqual(checked.signedAt.map(([name]) => name), ["record.test/log", "gate.test/g"]);
  assert.ok(checked.signedAt.every(([, ms]) => ms > 1_700_000_000_000));

  // The log's signature alone is enough only for someone who asks for no more.
  assert.equal(new Trust(keys.log).verify(receipt).index, receipt.index);
  // A countersigner that did not sign: the deal fixture's log has none.
  const other = fixture("deal");
  assert.equal(code(() => new Trust(other.keys.log, keys.countersigners).verify(other.view.entries[0].receipt)), "unsigned");
  // A log of the same name under another key.
  const impostor = readFileSync(new URL("../../deploy/record-gate/test-log.vkey", import.meta.url), "utf8").trim();
  assert.equal(code(() => new Trust(impostor).verify(receipt)), "unsigned");

  // A changed state: one more line claimed, or a signature byte flipped.
  const bigger = { ...receipt, checkpoint: receipt.checkpoint.replace(/^(.*\n)(\d+)\n/, (_, o, n) => `${o}${Number(n) + 1}\n`) };
  assert.equal(code(() => trust.verify(bigger)), "state");
  const lines = receipt.checkpoint.split("\n");
  const i = lines.findIndex((l) => l.startsWith("— gate.test/g "));
  const blob = Buffer.from(lines[i].split(" ")[2], "base64");
  blob[100] ^= 1;
  lines[i] = `— gate.test/g ${blob.toString("base64")}`;
  assert.equal(code(() => trust.verify({ ...receipt, checkpoint: lines.join("\n") })), "state");
  // A verifier key whose id does not belong to it.
  assert.equal(code(() => new Trust(keys.log.replace("record.test/log", "other.test/log"))), "key");
});

test("an entry is signed over its canonical bytes, under the record's label", () => {
  const entry = { kind: "delivery", deal: "agr_x", by: "seller@example.com", body: { obligation: 0, commitment: "sha256:dd" } };
  assert.equal(entryBytes(entry).toString(), '{"body":{"commitment":"sha256:dd","obligation":0},"by":"seller@example.com","deal":"agr_x","kind":"delivery","v":1}');
  // A proposal has no deal member; an empty body is an empty object.
  assert.equal(entryBytes({ kind: "acceptance", by: "a@example.com", deal: "agr_x" }).toString(), '{"body":{},"by":"a@example.com","deal":"agr_x","kind":"acceptance","v":1}');
  let signedOver = null;
  const signed = signEntry(entry, { presentation: "a~b~c~d", accessKey: { signRaw: (b) => { signedOver = Buffer.from(b); return Buffer.from("sig"); } } });
  assert.equal(signedOver.toString(), `dulybound-record/v1/entry\n${entryBytes(entry)}`);
  assert.deepEqual(Object.keys(signed).sort(), ["entry", "presentation", "signature"]);
  assert.equal(Buffer.from(signed.entry, "base64url").toString(), entryBytes(entry).toString());
});

test("a public entry checks from public data alone, back to both parties' people", () => {
  const { keys, audience, view, public: items } = fixture("deal");
  const trust = Trust.fromKeys(keys);
  const { issuerKey: typed } = fixture("deal");
  const opts = { audience, issuerKey: (iss) => (iss === "idp.test" ? typed : null) };
  const [approved, paid] = items.map((i) => checkPublic(i, trust, opts));
  assert.equal(approved.deal, view.id);
  assert.deepEqual(approved.carries.map((e) => e.kind), ["proposal", "acceptance"]);
  assert.deepEqual(approved.signers.map((s) => s.person), ["person@buyer.test", "person@seller.test"]);
  assert.deepEqual(paid.entry.body, { accepted: "acknowledged", currency: "USD", late: false, value_band: "1-10" });
  assert.equal(paid.signer.actor, "paymaster@pay.test");

  const bad = (change, o = {}) => { const i = clone(items[0]); change(i); return code(() => checkPublic(i, trust, o)); };
  assert.equal(bad((i) => { i.signed.signature = items[1].signed.signature; }), "mismatch");
  assert.equal(bad((i) => { i.receipt = items[1].receipt; }), "mismatch");
  assert.equal(bad(() => {}, { audience, issuerKey: () => null }), "signer");
  assert.equal(bad(() => {}, { audience: "https://elsewhere.test", issuerKey: opts.issuerKey }), "signer");
  // Another issuer of the same name: none of its signatures are there.
  const impostor = JSON.parse(Buffer.from(items[0].signed.presentation.split("~")[0].split(".")[1], "base64url"))["public-key"];
  assert.equal(bad(() => {}, { audience, issuerKey: () => impostor }), "signer");
});

test("a private half is salted, and so is a note", () => {
  const [a, b] = [halves({}, { held: false }), halves({}, { held: false })];
  assert.equal(a.body.private, privateHash(a.private));
  assert.notEqual(a.body.private, b.body.private);
  const stored = noteBytes("redo the last page");
  assert.equal(stored.length, 32 + 18);
  assert.equal(noteText(stored), "redo the last page");
});

test("canonical JSON is the same bytes as in Rust", () => {
  for (const [given, wanted] of JSON.parse(readFileSync(new URL("fixtures/canonical.json", import.meta.url), "utf8"))) assert.equal(canonical(JSON.parse(given)), wanted, given);
});

test("a gate's stamp checks, for the line that was asked for only", async () => {
  const f = fixture("stamp");
  const trust = new Trust(f.log, [f.gate]);
  const [line, signature] = [Buffer.from(f.line, "base64"), Buffer.from(f.signature, "base64")];
  assert.ok(trust.stamped(line, signature));
  const other = Buffer.from(line);
  other[8] ^= 1;
  assert.ok(!trust.stamped(other, signature));
  // A gate that answers with another line than it was asked for.
  const agent = { email: "a@a.test", assertionWithAccessKey: async () => ({ presentation: "p", accessKey: { signRaw: () => Buffer.from("s") } }) };
  let asked;
  const http = async (_, o) => ((asked = JSON.parse(o.body)), new Response(JSON.stringify({ time_ms: parseLine(line).timeMs, line: f.line, signature: f.signature })));
  const record = new Record({ url: "https://record.test", gate: "https://gate.test", agent, trust, http });
  const deal = `agr_${Buffer.alloc(32, 1).toString("base64url")}`;
  await assert.rejects(record.stamp(deal, Buffer.alloc(32, 5), { v: 1, deal, kind: "dispute", body: { note: "sha256:ee" } }), (e) => e.code === "mismatch");
  assert.equal(asked.presentation, "p");
  assert.equal(asked.tag, stampTag(Buffer.alloc(32, 5), deal, 0).toString("hex"));
});

test("a pause's line reads back, and nothing else passes for one", () => {
  const b = Buffer.alloc(73);
  b[0] = 4;
  b.writeBigUInt64BE(1797541990456n, 1);
  b.writeBigUInt64BE(1797541860123n, 9);
  const { kind, startMs, timeMs } = parseLine(b);
  assert.deepEqual({ kind, startMs, timeMs }, { kind: "pause", startMs: 1797541860123, timeMs: 1797541990456 });
  b[72] = 1;
  assert.throws(() => parseLine(b), RecordError);
});
