// Against fixtures the Rust tests write (RECORD_WRITE_FIXTURE): a deal read
// from the service, and a receipt countersigned by a gate. What Rust signs
// and commits to, JavaScript must check the same way.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Trust, checkDeal, parseLine, entryTag, stampTag, commitment, dealId, entryBytes, canonical, signEntry, RecordError } from "../src/record.mjs";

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
  assert.equal(entries[3].body.commitment, "sha256:dd");
  // The same lines, from the deal's key alone.
  const key = Buffer.from(view.key, "base64url");
  for (const e of entries) {
    const line = parseLine(Buffer.from(view.entries[e.n].receipt.line, "base64"));
    assert.ok(line.tag.equals(entryTag(key, view.id, e.n)));
    assert.ok(!line.tag.equals(stampTag(key, view.id, e.n)));
    assert.ok(line.hash.equals(commitment(key, Buffer.from(canonical(e.signed)))));
  }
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
