// The Dulybound record, from JavaScript: check a receipt, check that a deal
// read from the store is the deal the log holds, sign and write entries.
// No dependencies; ML-DSA-44 is Node's (24.7 and later).
//
// Formats are those of docs/design.md and docs/entries.md, and of
// crates/record-core, which this mirrors.
import { constants, createHash, createHmac, createPublicKey, randomBytes, verify as nodeVerify } from "node:crypto";

const LINE_LEN = 73;
const SIG_LEN = 2420; // an ML-DSA-44 signature
const ML_DSA_44 = 0x06; // the signed-note signature type
const CLOCKS_MS = 5 * 60 * 1000; // how far apart the signers' clocks may be
const ASK = Buffer.from("dulybound-gate/v1/ask\n"); // signed to ask a gate for a stamp
const STAMP = Buffer.from("dulybound-gate/v1/stamp\n"); // signed by the gate, with the line
const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};
const b64u = (b) => Buffer.from(b).toString("base64url");

export class RecordError extends Error {
  constructor(code, detail) {
    super(detail ? `${code}: ${detail}` : code);
    this.code = code;
    this.detail = detail;
  }
}
const fail = (code, detail) => { throw new RecordError(code, detail); };

// --- lines, tags ----------------------------------------------------------

/** A log line: `kind(1) | time_ms(8, big-endian) | tag(32) | hash(32)`. */
export function parseLine(bytes) {
  const b = Buffer.from(bytes);
  if (b.length !== LINE_LEN) fail("malformed", "a line is 73 bytes");
  const kind = b[0] === 1 ? "entry" : b[0] === 2 ? "stamped" : b[0] === 3 ? "public" : b[0] === 4 && b.subarray(17).every((x) => x === 0) ? "pause" : fail("malformed", "unknown kind of line");
  return { kind, timeMs: Number(b.readBigUInt64BE(1)), tag: b.subarray(9, 41), hash: b.subarray(41, 73), bytes: b, ...(kind === "pause" && { startMs: Number(b.readBigUInt64BE(9)) }) };
}

function mac(key, label, parts) {
  const m = createHmac("sha256", key);
  m.update(label);
  m.update(Buffer.from([0]));
  for (const p of parts) m.update(p);
  return m.digest();
}
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };

/** The 32 bytes of a deal id (`agr_` and base64url). */
export function dealDigest(id) {
  const b = String(id).startsWith("agr_") ? Buffer.from(id.slice(4), "base64url") : Buffer.alloc(0);
  if (b.length !== 32) fail("malformed", "not a deal's id");
  return b;
}
/** The tag of a deal's `n`th entry. `key` is the deal's key, 32 bytes. */
export const entryTag = (key, dealId, n) => mac(key, "dulybound-record/v1/entry", [dealDigest(dealId), u64(n)]);
/** The tag of a deal's `n`th stamped dispute. */
export const stampTag = (key, dealId, n) => mac(key, "dulybound-record/v1/stamp", [dealDigest(dealId), u64(n)]);
/** What a line holds of a signed entry. */
export const commitment = (key, signedBytes) => mac(key, "dulybound-record/v1/commit", [signedBytes]);
/** What a stamped line holds of the dispute entry it keeps a place for. */
export const stampCommitment = (key, entryBytes) => mac(key, "dulybound-record/v1/stamp-commit", [entryBytes]);

// --- base64, taken only as it is written -------------------------------------

/** Bytes from base64 (or base64url, unpadded). Node reads past spaces, other
 *  alphabets and missing padding; a verifier that does would take what
 *  another refuses. */
function strict(text, encoding, what) {
  const bytes = Buffer.from(typeof text === "string" ? text : "", encoding);
  if (typeof text !== "string" || bytes.toString(encoding) !== text) fail("malformed", `${what} is not ${encoding}`);
  return bytes;
}

// --- canonical JSON ---------------------------------------------------------

/** Canonical JSON (RFC 8785) for what entries hold: sorted keys, no
 *  whitespace, whole numbers as integers. */
export function canonical(v) {
  if (v === null || typeof v === "boolean") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) fail("malformed", "not a JSON number");
    return Number.isInteger(v) ? String(v) : JSON.stringify(v);
  }
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (typeof v === "object") {
    return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;
  }
  return fail("malformed", "not JSON");
}

/** An entry's bytes: what is signed, and for a proposal what the deal's id
 *  is the hash of. */
export function entryBytes(entry) {
  const e = { v: 1, kind: entry.kind, by: entry.by, body: entry.body ?? {} };
  if (entry.deal != null) e.deal = entry.deal;
  if (entry.carries?.length) e.carries = entry.carries;
  return Buffer.from(canonical(e), "utf8");
}
/** A deal's id: the hash of its proposal's body in canonical JSON. */
export const dealId = (proposal) => `agr_${b64u(sha256(Buffer.from(canonical(proposal.body ?? {}), "utf8")))}`;
/** The hash of content as entries carry it. */
export const contentHash = (bytes) => `sha256:${sha256(Buffer.from(bytes)).toString("hex")}`;

// --- public entries and private halves ---------------------------------------

/** The kinds the record serves to anyone. */
export const PUBLIC_KINDS = new Set(["approved", "ended", "paid", "unpaid", "settled", "refunded", "adjudicator", "opened", "ruling"]);
/** The kinds whose body has a public and a private half. */
export const HALVED_KINDS = new Set(["proposal", "approved", "opened", "ruling"]);
/** What an outsider may come to read of each kind, and nothing else. */
const PLAIN = {
  proposal: ["parties", "roles", "adjudicator", "paymaster"], acceptance: [], dispute: ["note"],
  approved: [], opened: [], settled: [], refunded: [], ended: ["reason"], adjudicator: ["from", "to"], ruling: ["outcome"],
  paid: ["accepted", "late", "value_band", "currency"], unpaid: ["debtor", "creditor", "value_band", "currency", "ruled"],
};
/** Every kind of entry there is. */
const KINDS = new Set([...PUBLIC_KINDS, "proposal", "acceptance", "withdrawal", "declined", "delivery", "acknowledgement", "changes", "silence", "dispute", "response", "replace_adjudicator", "handoff", "receipt", "failed"]);
/** How deep an entry may be nested. */
const DEEPEST = 127;
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/** The hash of a private half, as the entry carries it. */
export const privateHash = (half) => contentHash(Buffer.from(canonical(half), "utf8"));

/** A body of two halves → `{ body, private }`: the body to sign, and the
 *  private half, salted, to send with the entry. */
export function halves(publicHalf, privateFields) {
  const half = { ...privateFields, salt: b64u(randomBytes(32)) };
  return { body: { public: publicHalf, private: privateHash(half) }, private: half };
}

/** The body an entry shows: its public half if it has two. */
export const plainBody = (entry) => (HALVED_KINDS.has(entry.kind) ? entry.body?.public : entry.body) ?? {};

function checkPlain(entry) {
  if (HALVED_KINDS.has(entry.kind) && (!isObject(entry.body) || Object.keys(entry.body).sort().join() !== "private,public" || typeof entry.body.private !== "string")) fail("malformed", "the body has a public half and the hash of a private one");
  const half = plainBody(entry);
  const known = PLAIN[entry.kind];
  if (!isObject(half)) fail("malformed", "the body is not an object");
  const extra = known && Object.keys(half).find((k) => !known.includes(k));
  if (extra) fail("malformed", `${extra} has no place in what the public can read of this entry`);
  for (const [group, members] of [["parties", ["proposer", "acceptor"]], ["roles", ["payer", "payee"]]]) {
    const other = known && isObject(half[group]) && Object.keys(half[group]).find((k) => !members.includes(k));
    if (other) fail("malformed", `${group} has no ${other}`);
  }
}

/** Text as a note is stored: 32 random bytes, then the text. */
export const noteBytes = (text) => Buffer.concat([randomBytes(32), Buffer.from(text, "utf8")]);
/** The text of a stored note. */
export const noteText = (stored) => Buffer.from(stored).subarray(32).toString("utf8");

/** The signed object's bytes: what a line's hash is taken over. */
const signedBytes = ({ entry, presentation, signature }) => Buffer.from(canonical({ entry, presentation, signature }), "utf8");

function depth(v) {
  let [deepest, level] = [0, [v]];
  while ((level = level.filter((x) => x !== null && typeof x === "object")).length) {
    if (++deepest > DEEPEST) fail("malformed", "nested too deep");
    level = level.flatMap((x) => Object.values(x));
  }
}

function openSigned(signed) {
  if (!isObject(signed) || ![signed.entry, signed.presentation, signed.signature].every((x) => typeof x === "string")) fail("malformed", "not a signed entry");
  const bytes = strict(signed.entry, "base64url", "an entry");
  const entry = JSON.parse(bytes.toString("utf8"));
  if (!isObject(entry) || entry.v !== 1 || !KINDS.has(entry.kind) || typeof entry.by !== "string") fail("malformed", "not an entry");
  depth(entry);
  if (!entryBytes(entry).equals(bytes)) fail("mismatch", "the entry is not in canonical form");
  return entry;
}

// --- who signed, as of then ---------------------------------------------------

/** A BrowserID key, `mldsa44:…` or `rsa3072-pss-sha256:…` (base64url). */
function checkSignature(typed, message, signature) {
  const at = String(typed).indexOf(":");
  const [alg, raw] = [typed.slice(0, at), typed.slice(at + 1)];
  if (alg === "mldsa44") return nodeVerify(null, message, createPublicKey({ format: "jwk", key: { kty: "AKP", alg: "ML-DSA-44", pub: raw } }), signature);
  const key = createPublicKey({ format: "jwk", key: { kty: "RSA", n: raw, e: "AQAB" } });
  if (key.asymmetricKeyDetails.modulusLength !== 3072) fail("signer", "not a key BrowserID has");
  return nodeVerify("sha256", message, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, signature);
}

function openJws(jws, typed, what) {
  const [h, p, s] = String(jws).split(".");
  const header = JSON.parse(Buffer.from(h || "", "base64url").toString("utf8"));
  if (header.alg !== (String(typed).startsWith("mldsa44:") ? "ML-DSA-44" : "PS256")) fail("signer", `${what}: signed with another algorithm than its key's`);
  if (!checkSignature(typed, Buffer.from(`${h}.${p}`, "latin1"), Buffer.from(s || "", "base64url"))) fail("signer", `${what}: the signature does not check`);
  return JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
}
const peek = (jws) => JSON.parse(Buffer.from(String(jws).split(".")[1] || "", "base64url").toString("utf8"));
/** `*`, `<namespace>.*`, or the holder itself. */
const holds = (matcher, holder) => matcher === "*" || matcher === holder || (String(matcher).endsWith(".*") && String(holder).startsWith(matcher.slice(0, -1)));
const covers = (pattern, value) => pattern === value || (pattern.includes("*") && value.startsWith(pattern.slice(0, pattern.indexOf("*"))) && value.endsWith(pattern.slice(pattern.indexOf("*") + 1)));

/**
 * Who signed an entry, from what was signed alone, as of `atMs`. Returns
 * `{ actor, person, scopes }`. `issuerKey(issuer, identity)` gives the typed
 * key of an issuer, or null if it may not speak for that identity: find it
 * as BrowserID says, through DNSSEC. A managed agent's presentation (seven
 * objects) is for the Rust client; here it fails as `managed`.
 */
export function signerOf(signed, { audience, atMs, issuerKey }) {
  const parts = String(signed.presentation).split("~");
  if (parts.length === 7) fail("managed", "a managed agent's presentation is not checked here");
  if (parts.length !== 4) fail("signer", "not a presentation");
  const keyOf = (iss, identity) => issuerKey(iss, identity) || fail("signer", `${iss} may not speak for ${identity}`);
  const at = Math.floor(atMs / 1000);
  const current = (c, what) => { if (!(c.iat <= at + CLOCKS_MS / 1000 && at <= c.exp)) fail("signer", `${what} was not valid then`); return c; };
  const [c0, , w0, g0] = parts.map(peek);
  const cert = current(openJws(parts[0], keyOf(c0.iss, c0.identity), "access cert"), "access cert");
  const assertion = current(openJws(parts[1], cert["public-key"], "assertion"), "assertion");
  const config = current(openJws(parts[3], keyOf(g0.iss, w0.grantor), "config cert"), "config cert");
  const warrant = current(openJws(parts[2], config["public-key"], "warrant"), "warrant");
  if (cert.typ !== "browserid-access-cert-v1" || config.typ !== "browserid-device-cert-v1" || config.purpose !== "authorization") fail("signer", "not the certificates a presentation has");
  if (assertion.aud !== audience || warrant.audience !== audience) fail("signer", "made for another address");
  if (!config.identities.some((i) => covers(i, warrant.grantor))) fail("signer", "the grant is not its grantor's");
  const bindings = [].concat(warrant.binding ?? []);
  const holder = bindings.filter((b) => b.kind === "holder").map((b) => b.matcher).concat(warrant.holder ?? []);
  if (warrant.grantee !== cert.identity || !holder.length || !holder.every((m) => holds(m, cert.holder))) fail("signer", "the grant is to someone else");
  if (bindings.some((b) => b.kind !== "holder" && !(b.kind === "requester" && assertion.req_origin && b.origin === assertion.req_origin))) fail("signer", "the grant is for requests from another site");
  if (assertion.req_origin && !bindings.some((b) => b.kind === "requester")) fail("signer", "a request from a site, and the grant names none");
  const entry = openSigned(signed);
  const scopes = (warrant.scopes || []).map((s) => (typeof s === "string" ? s : s.scope));
  for (const limits of [cert.constraints, config.constraints].filter((c) => c != null)) {
    if (Object.keys(limits).some((k) => !["aud", "scopes", "max-ttl"].includes(k))) fail("signer", "a certificate has a limit not known here");
    if (limits.aud != null && !limits.aud.hashes.includes(b64u(sha256(strict(limits.aud.salt, "base64url", "a salt"), audience)))) fail("signer", "a certificate is not for this address");
    if (limits.scopes != null && scopes.some((s) => !limits.scopes.includes(s))) fail("signer", "a certificate does not allow what is granted");
    if (limits["max-ttl"] != null && warrant.exp - warrant.iat > limits["max-ttl"]) fail("signer", "the grant is good for longer than a certificate allows");
  }
  if (entry.by !== cert.identity || !(warrant.grantor === cert.identity || scopes.includes("record:write"))) fail("signer", `not an entry ${cert.identity} may write`);
  if (!checkSignature(cert["public-key"], Buffer.concat([CONTEXT, Buffer.from(signed.entry, "base64url")]), Buffer.from(signed.signature, "base64url"))) fail("signer", "the signature is not over this entry");
  return { actor: cert.identity, person: warrant.grantor, scopes };
}

/**
 * Checks a public entry (`GET /v1/public`) from public data alone: the log's
 * receipt, that the line is this entry's, and that it carries the party
 * entries its kind must. With `audience` (the record's address) and
 * `issuerKey` (see `signerOf`), also who signed it and each entry it carries.
 * Returns `{ index, timeMs, deal, entry, carries, signer?, signers? }`.
 */
export function checkPublic(item, trust, { audience = null, issuerKey = null } = {}) {
  const { index, line } = trust.verify(item.receipt);
  if (index !== item.index || line.timeMs !== item.time_ms) fail("mismatch", "the receipt is for another line");
  if (line.kind !== "public" || !line.hash.equals(sha256(signedBytes(item.signed)))) fail("mismatch", "the line is not this public entry's");
  const open = (signed) => { const e = openSigned(signed); checkPlain(e); return e; };
  const entry = open(item.signed);
  if (!PUBLIC_KINDS.has(entry.kind)) fail("mismatch", "that kind of entry is not public");
  const carries = (entry.carries || []).map(open);
  const expected = { approved: "proposal,acceptance", opened: "dispute" }[entry.kind] || "";
  if (carries.map((e) => e.kind).join() !== expected) fail("mismatch", "the entry does not carry the party entries it should");
  if (carries.some((e) => (e.kind === "proposal" ? dealId(e) : e.deal) !== entry.deal)) fail("mismatch", "the entry carries one of another deal");
  if (entry.kind === "approved") {
    const { parties, paymaster } = carries[0].body.public;
    if (parties?.proposer !== carries[0].by || parties?.acceptor !== carries[1].by || paymaster !== entry.by) fail("mismatch", "the entries are not by those the proposal names");
  }
  const out = { index, timeMs: line.timeMs, deal: entry.deal, entry, carries };
  if (issuerKey) {
    out.signer = signerOf(item.signed, { audience, atMs: item.time_ms, issuerKey });
    // A carried entry's own line is private; its assertion says when it was signed.
    out.signers = (entry.carries || []).map((signed) => {
      const atMs = peek(signed.presentation.split("~")[1]).iat * 1000;
      if (atMs > item.time_ms + 300_000) fail("signer", "a carried entry was signed after the one that carries it");
      return signerOf(signed, { audience, atMs, issuerKey });
    });
  }
  return out;
}

// --- signed states and receipts --------------------------------------------

function parseVkey(vkey) {
  const text = String(vkey);
  const [a, b] = [text.indexOf("+"), text.indexOf("+", text.indexOf("+") + 1)];
  if (a <= 0 || b < 0) fail("key", "a verifier key is <name>+<id>+<key>");
  const name = text.slice(0, a);
  const id = parseInt(text.slice(a + 1, b), 16);
  const key = Buffer.from(text.slice(b + 1), "base64");
  if (key[0] !== ML_DSA_44 || key.length !== 1313) fail("key", `${name}: not an ML-DSA-44 key`);
  if (sha256(name, "\n", key).readUInt32BE(0) !== id) fail("key", `${name}: the key id does not match the key`);
  return { name, id, pub: createPublicKey({ format: "jwk", key: { kty: "AKP", alg: "ML-DSA-44", pub: b64u(key.subarray(1)) } }) };
}

function lenPrefixed(s) {
  const b = Buffer.from(s, "utf8");
  if (b.length < 1 || b.length > 255) fail("malformed", "a name is 1 to 255 bytes");
  return Buffer.concat([Buffer.from([b.length]), b]);
}

/** Who must have signed a state for it to count: the log and its
 *  countersigners, each by its verifier key. */
export class Trust {
  constructor(logVkey, countersignerVkeys = []) {
    this.log = parseVkey(logVkey);
    this.countersigners = countersignerVkeys.map(parseVkey);
    this.signers = [this.log, ...this.countersigners];
    this.origin = this.log.name;
  }

  /** From the log's `/v1/keys`. Take the keys from somewhere you trust: a
   *  log can say anything about itself. */
  static fromKeys(keys) { return new Trust(keys.log, keys.countersigners || []); }

  /** Whether a countersigner (a gate) signed that it stamped `line`, 73
   *  bytes. With no countersigners there is nobody to ask: any line passes. */
  stamped(line, signature) {
    if (!this.countersigners.length) return true;
    const [message, sig] = [Buffer.concat([STAMP, Buffer.from(line)]), Buffer.from(signature)];
    return line[0] === 2 && sig.length === SIG_LEN && this.countersigners.some((c) => nodeVerify(null, message, c.pub, sig));
  }

  /** Checks a signed state (a checkpoint note) → { origin, size, hash,
   *  signedAt: [[name, ms]] }. Every signer must have signed it. */
  openState(checkpoint) {
    const text = String(checkpoint);
    const split = text.lastIndexOf("\n\n");
    if (split < 0 || !text.endsWith("\n")) fail("state", "not a signed note");
    const body = text.slice(0, split + 1);
    const [origin, sizeText, hashText] = body.split("\n");
    if (!/^(0|[1-9][0-9]*)$/.test(sizeText || "")) fail("state", "the state has no size");
    const size = Number(sizeText);
    const hash = strict(hashText || "", "base64", "the root hash");
    if (hash.length !== 32) fail("state", "the state has no root hash");
    if (origin !== this.origin) fail("origin", `the state is ${origin}'s, not ${this.origin}'s`);
    const sigs = text.slice(split + 2, -1).split("\n").map((l) => {
      const [dash, name, blob, more] = l.split(" ");
      if (dash !== "—" || !name || !blob || more !== undefined) fail("state", "not a signed note");
      const b = strict(blob, "base64", "a signature");
      if (b.length < 5) fail("state", "not a signed note");
      return { name, id: b.readUInt32BE(0), sig: b.subarray(4) };
    });
    const signedAt = [];
    for (const s of this.signers) {
      const found = sigs.find((x) => x.name === s.name && x.id === s.id && x.sig.length === 8 + SIG_LEN);
      if (!found) fail("unsigned", `${s.name} has not signed this state`);
      const seconds = found.sig.readBigUInt64BE(0);
      const message = Buffer.concat([Buffer.from("subtree/v1\n\0", "latin1"), lenPrefixed(s.name), u64(seconds), lenPrefixed(origin), u64(0), u64(size), hash]);
      if (!nodeVerify(null, message, s.pub, found.sig.subarray(8))) fail("state", `${s.name}'s signature does not check`);
      signedAt.push([s.name, Number(seconds) * 1000]);
    }
    return { origin, size, hash, signedAt };
  }

  /** Checks a receipt → { index, line, stateSize, signedAt }. */
  verify(receipt) {
    const line = parseLine(strict(receipt.line, "base64", "the line"));
    const state = this.openState(receipt.checkpoint);
    if (!Array.isArray(receipt.proof)) fail("malformed", "the receipt has no proof");
    const proof = receipt.proof.map((h) => {
      const b = strict(h, "base64", "a proof hash");
      if (b.length !== 32) fail("malformed", "a proof hash is not 32 bytes");
      return b;
    });
    const root = rootFromInclusion(receipt.index, state.size, sha256(Buffer.from([0]), line.bytes), proof);
    if (!root || !root.equals(state.hash)) fail("proof", "the line is not in the state the receipt names");
    // Nobody signs a line before it is there.
    const early = line.kind !== "stamped" && state.signedAt.find(([, at]) => at > 0 && line.timeMs > at + CLOCKS_MS);
    if (early) fail("time", `the line is dated after ${early[0]} signed the state it is in`);
    return { index: receipt.index, line, stateSize: state.size, signedAt: state.signedAt };
  }
}

/** RFC 9162, 2.1.3.2: the root an inclusion proof leads to, or null. */
function rootFromInclusion(index, size, leaf, proof) {
  if (!Number.isSafeInteger(index) || index < 0 || index >= size) return null;
  let fn = BigInt(index), sn = BigInt(size) - 1n, r = leaf;
  for (const p of proof) {
    if (sn === 0n) return null;
    if ((fn & 1n) === 1n || fn === sn) {
      r = sha256(Buffer.from([1]), p, r);
      while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
    } else {
      r = sha256(Buffer.from([1]), r, p);
    }
    fn >>= 1n; sn >>= 1n;
  }
  return sn === 0n ? r : null;
}

// --- a deal read from the store ---------------------------------------------

/**
 * Checks a deal as the store gave it (`GET /v1/deals/{id}`) against the log:
 * each entry has a receipt that checks, for a line carrying that entry's tag
 * and hash under the deal's key, and the entries are numbered with no gaps
 * from `first`. Returns the entries opened:
 * `[{ n, index, timeMs, kind, by, body, private, entry, signed }]`.
 *
 * What this cannot show is that the store gave every entry up to now: ask
 * the log (or the gate) for the tag after the last one to know.
 */
export function checkDeal(view, trust, { first = 0 } = {}) {
  const key = strict(view.key, "base64url", "the deal's key");
  if (key.length !== 32) fail("malformed", "the deal's key is not 32 bytes");
  const out = [];
  let n = first, lastTime = 0;
  for (const e of view.entries || []) {
    if (e.n !== n) fail("gap", `entry ${n} is missing`);
    // What no signed state shows yet may still be anything: read up to there.
    if (!e.receipt && n > 0) break;
    if (!e.receipt) fail("unpublished", `entry ${n} has no receipt yet`);
    const checked = trust.verify(e.receipt);
    if (checked.index !== e.index) fail("mismatch", `entry ${n}: the receipt is for another line`);
    const entry = openSigned(e.signed);
    checkPlain(entry);
    const open = PUBLIC_KINDS.has(entry.kind);
    if (checked.line.kind !== (open ? "public" : "entry") || !checked.line.tag.equals(entryTag(key, view.id, n))) fail("mismatch", `entry ${n}: the line is not this deal's entry ${n}`);
    if (!checked.line.hash.equals(open ? sha256(signedBytes(e.signed)) : commitment(key, signedBytes(e.signed)))) fail("mismatch", `entry ${n}: the line is for other content`);
    if (checked.line.timeMs < lastTime) fail("mismatch", `entry ${n}: earlier than the entry before it`);
    lastTime = checked.line.timeMs;
    if (n === 0 ? dealId(entry) !== view.id : entry.deal !== view.id) fail("mismatch", `entry ${n}: belongs to another deal`);
    if (!HALVED_KINDS.has(entry.kind) && e.private != null) fail("mismatch", `entry ${n}: this kind of entry has no private half`);
    if (HALVED_KINDS.has(entry.kind)) {
      if (!isObject(e.private) || strict(e.private.salt ?? "", "base64url", "the salt").length !== 32) fail("malformed", `entry ${n}: a private half is an object with a salt of 32 bytes`);
      if (privateHash(e.private) !== entry.body.private) fail("mismatch", `entry ${n}: the private half is not the one it carries the hash of`);
    }
    out.push({ n, private: e.private ?? null, index: e.index, timeMs: checked.line.timeMs, kind: entry.kind, by: entry.by, body: entry.body, entry, signed: e.signed });
    n += 1;
  }
  return out;
}

// --- writing ----------------------------------------------------------------

const CONTEXT = Buffer.from("dulybound-record/v1/entry\n", "utf8");

/**
 * Signs an entry. `presentation` is a BrowserID presentation for the
 * record's address and `accessKey` the access key that made it (an agent's
 * `assertionWithAccessKey(audience)` gives both); `accessKey.signRaw(bytes)`
 * signs.
 */
export function signEntry(entry, { presentation, accessKey }) {
  const bytes = entryBytes(entry);
  return { entry: b64u(bytes), presentation, signature: b64u(accessKey.signRaw(Buffer.concat([CONTEXT, bytes]))) };
}

/** The record over HTTP, for one agent. */
export class Record {
  /**
   * @param {object} o
   * @param {string} o.url       the record's address; also the audience
   * @param {object} o.agent     has `assertionWithAccessKey(audience)` and `email`
   * @param {Trust}  [o.trust]   checks what is read; without it nothing is checked
   * @param {string} [o.gate]    a gate's address, for `stamp`
   */
  constructor({ url, agent, trust = null, gate = null, http = fetch, audience = null }) {
    this.url = String(url).replace(/\/+$/, "");
    this.audience = audience || new URL(this.url).origin;
    this.agent = agent;
    this.trust = trust;
    this.gate = gate && String(gate).replace(/\/+$/, "");
    this.http = http;
  }

  get by() { return this.agent.email; }

  async #json(res) {
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new RecordError(body.error || `http_${res.status}`, body.detail);
    return body;
  }

  async #auth() {
    const { presentation } = await this.agent.assertionWithAccessKey(this.audience);
    return { authorization: `BrowserID ${presentation}` };
  }

  /** A read. The record takes none on a presentation that signed an entry,
   *  and two made in one second by one key are the same: then, once more
   *  with the next second's. */
  async #read(path) {
    const ask = async () => this.http(`${this.url}${path}`, { headers: await this.#auth() });
    const res = await ask();
    if (res.status !== 401 || (await res.clone().json().catch(() => ({}))).error !== "spent_presentation") return res;
    await new Promise((r) => setTimeout(r, 1000));
    return ask();
  }

  /** Public entries after the place `after`, waiting up to `wait` seconds
   *  for one: `{ entries, next, time_ms }`. Check each with `checkPublic`. */
  async public({ after = null, wait = 0 } = {}) {
    return this.#json(await this.http(`${this.url}/v1/public?wait=${wait}${after == null ? "" : `&after=${after}`}`));
  }

  /**
   * Writes an entry `{ kind, deal?, body?, private?, carries? }` by this
   * agent; for a kind of two halves `body` and `private` are what `halves`
   * gives. `key` is the deal's key (32 bytes): a
   * proposal brings it, and the receipt is checked with it. Returns `{ deal, n, index, time_ms,
   * receipt, status }`, or throws a RecordError whose `code` is the rule the
   * log refused it under.
   */
  async write(entry, { key = null } = {}) {
    const signed = signEntry({ ...entry, by: this.by }, await this.agent.assertionWithAccessKey(this.audience));
    const body = { ...signed, ...(entry.private ? { private: entry.private } : {}), ...(key && entry.kind === "proposal" ? { key: b64u(key) } : {}) };
    const placed = await this.#json(await this.http(`${this.url}/v1/entries`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }));
    if (!this.trust) return placed;
    if (!placed.receipt) fail("unproved", "the record gave no receipt for the entry: read the deal to see whether it has it");
    // For this very entry, not just any line. With no key given the tag,
    // which says which deal and place it is, cannot be checked.
    const { index, line } = this.trust.verify(placed.receipt);
    const open = PUBLIC_KINDS.has(entry.kind);
    const ofKey = !key || (line.tag.equals(entryTag(key, entry.deal ?? placed.deal, placed.n)) && (open || line.hash.equals(commitment(key, signedBytes(signed)))));
    if (index !== placed.index || (entry.deal ?? placed.deal) !== placed.deal || line.kind !== (open ? "public" : "entry") || !ofKey || (open && !line.hash.equals(sha256(signedBytes(signed))))) fail("mismatch", "the receipt is not for the entry that was sent");
    return placed;
  }

  /** A deal: `{ id, key, status, deal, entries }`, its entries checked
   *  against the log when there is a `trust`. `after` and `wait` (seconds)
   *  hold the read until there is an entry past number `after`. */
  async deal(id, { after = null, wait = 0 } = {}) {
    const q = after == null ? "" : `?after=${after}&wait=${wait}`;
    const view = await this.#json(await this.#read(`/v1/deals/${encodeURIComponent(id)}${q}`));
    if (view.id !== id) fail("mismatch", `asked for ${id}, the record sent ${view.id}`);
    if (this.trust) view.checked = checkDeal(view, this.trust, { first: after == null ? 0 : after + 1 });
    return view;
  }

  /** This agent's deals, and those naming it paymaster or adjudicator. */
  async deals() {
    return (await this.#json(await this.#read("/v1/deals"))).deals;
  }

  /** Keeps content for a deal; returns its hash, as an entry names it. */
  async put(deal, bytes) {
    const body = Buffer.from(bytes);
    const hash = contentHash(body);
    await this.#json(await this.http(`${this.url}/v1/deals/${encodeURIComponent(deal)}/content/${hash}`, { method: "PUT", headers: { ...(await this.#auth()), "content-type": "application/octet-stream" }, body }));
    return hash;
  }

  /** Content by its hash, checked against it. */
  async get(deal, hash) {
    const res = await this.#read(`/v1/deals/${encodeURIComponent(deal)}/content/${hash}`);
    if (!res.ok) await this.#json(res);
    const bytes = Buffer.from(await res.arrayBuffer());
    if (contentHash(bytes) !== hash) fail("mismatch", "the store sent other content");
    return bytes;
  }

  /**
   * For a dispute the log will not take: has the gate stamp a line that
   * holds the dispute's place in the deal. `n` is how many stamped disputes
   * the deal already has. Returns the gate's `{ time_ms, line, signature }`,
   * checked: keep it, it proves the stamp. Write the same dispute entry to
   * the log within 48 hours. The agent signs in, as strangers share few stamps.
   */
  async stamp(deal, key, disputeEntry, n = 0) {
    if (!this.gate) fail("no_gate", "no gate was given");
    const [tag, hash] = [stampTag(key, deal, n), stampCommitment(key, entryBytes({ ...disputeEntry, by: this.by }))];
    const { presentation, accessKey } = await this.agent.assertionWithAccessKey(this.audience);
    const body = { tag: tag.toString("hex"), hash: hash.toString("hex"), presentation, signature: b64u(accessKey.signRaw(Buffer.concat([ASK, tag, hash]))) };
    const stamp = await this.#json(await this.http(`${this.gate}/v1/stamp`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }));
    const line = parseLine(Buffer.from(String(stamp.line), "base64"));
    if (line.kind !== "stamped" || !line.tag.equals(tag) || !line.hash.equals(hash) || line.timeMs !== stamp.time_ms) fail("mismatch", "the gate stamped another line than it was asked to");
    if (this.trust && !this.trust.stamped(line.bytes, Buffer.from(stamp.signature || "", "base64"))) fail("unsigned", "the gate's signature on the stamp does not check");
    return stamp;
  }
}
