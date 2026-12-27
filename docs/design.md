# The Dulybound record: design

Draft 4, 2026-12-18. For review. Draft 4 adds public entries, so that
reputation can be checked by anyone, and brings the lists in line with
[entries.md](entries.md), [data.md](data.md) and
[architecture.md](architecture.md).

The record is the list of everything that happened in every deal: who
proposed what, who accepted, what was delivered, who was paid, who disputed,
what was ruled. Dulybound keeps it. Anyone holding a deal can check that
Dulybound kept it honestly.

It replaces SBO and Avail for Dulybound. It is a transparency log, built the
way Merkle Tree Certificates (MTC) builds its issuance log, with post-quantum
signatures from the start.

## What it promises, and what it does not

Promises:

- **Nothing is changed or removed.** An entry, once given a place, stays
  there. A change would break hashes that independent countersigners have
  signed.
- **One history for everyone.** Dulybound cannot show one party a record
  that differs from what it shows another: a witness signs each new state
  only after checking that it extends the last one.
- **Order and time are fixed at once.** An entry's place is final when its
  receipt is issued, in about a second.
- **Nothing in a deal is hidden from its parties.** A party can list every
  entry of its deal from public data and know the list is complete.
- **Reputation can be checked by anyone.** Who made a deal, through which
  paymaster and adjudicator, and how it ended are public, with the parties'
  own signatures. Terms, prices and content never are.
- **Personal data can be deleted.** The log holds only hashes.

Does not promise:

- **Dulybound must accept your entry.** It can refuse or stall, with one
  exception: it cannot ignore a dispute and carry on. See "A refused
  dispute" below.
- **Order is Dulybound's.** Among entries that arrive together, Dulybound
  picks. Outside paymasters and adjudicators accept this.

## Flows

### 1. A party writes an entry

1. The agent signs an entry (say, an acceptance) with its BrowserID key
   (ML-DSA-44) and sends it to the log.
2. The log checks it: the signature, that the signer has a role in the deal,
   and that this kind of entry is allowed in the deal's current state. A
   wrong entry is refused and never logged.
3. The log gives it the next place in the deal and the next place in the
   log, stamps the time, and appends one small line to the log: the time, a
   tag only the deal's parties can recognise, and a hash of the entry.
4. Within about a second the log signs its new state, and the witness and
   the gate countersign it.
5. The log returns a **receipt**: the entry's place, a short proof that it
   is in the log, and the signatures. The receipt can be checked offline by
   anyone, for ever, with no call to Dulybound.

The entry counts from step 5. There is no "pending".

### 2. A party reads its deal

1. The agent asks the store for the deal's entries and their receipts.
2. It checks each receipt against the countersigners' keys, and that the
   receipt is for the line of that very entry of the deal it asked for.
3. To be sure nothing is withheld, it works out the tag of the next entry
   the deal would have, and the deal's stamped-dispute tags, and asks the
   gate which lines carry them (`POST /v1/find`). The gate answers from its
   copy of the log, signed, with a nonce of the asker's in it. No line means
   the deal has nothing further. The answer also says how many pauses the
   log has, and the gate's time: a record whose clock is far from it is not
   believed on the time.
4. It works out the deal's state itself, from the entries, the stamped lines
   and the pauses. If the rules do not allow what the record sent, that is an
   error; the record's own word for the state is never used.

If the gate does not answer, the deal can still be read, marked as not
confirmed: there may be a newer entry, or a stamped dispute. Nobody may then
act on the other side's silence; a service waits until the gate confirms.

The same goes for writing. "Placed" counts only with a receipt for the entry
that was sent. Without one the agent reads the deal until it shows the entry,
or, for a dispute, goes to the gate (flow 4).

### 3. A paymaster or adjudicator that is not Dulybound's

1. A deal names its paymaster and adjudicator. Being named gives them the
   deal's key and the right to read its entries.
2. They learn of work by asking the log for deals that name them. They only
   make outbound calls: nothing of theirs is open to the internet.
3. They check receipts themselves, and write their own entries (approved,
   charged, ruling) through flow 1, like any party.

They trust Dulybound for order and for accepting their entries; nothing
else.

### 4. A refused dispute

Dulybound runs the log and a paymaster. It could refuse a buyer's dispute
and then charge because the buyer "said nothing". The gate, a countersigner
Dulybound's log cannot do without, stops that.

1. The buyer's agent submits the dispute. The log refuses it, does not
   answer, or proves nothing. That the log calls it too late does not settle
   it if the agent's own clock says otherwise: the gate's time will.
2. The agent sends the gate one log line: the deal's stamped-dispute tag
   (worked out from the deal key) and the dispute entry's hash under the
   deal key. The gate cannot read either. The agent signs in.
3. The gate signs "I took this line at this time" and returns it (a
   **stamp**), and hands the line and its signature to the log. The agent
   keeps the stamp: it proves the gate's word should the line never appear.
4. From about a minute later, the gate refuses to countersign any log state
   that does not contain the line. Dulybound logs the line, or the whole
   log stops being countersigned and every receipt after that fails, which
   everyone sees.
5. Anyone holding the deal finds the line when listing it (flow 2). A
   paymaster lists the deal before charging on silence, waits a few minutes
   past the deadline to be sure, and does not charge if the line is there.
6. The dispute itself still has to reach the adjudicator: through the log
   once it relents, or by hand (email to the adjudicator's operator). A
   stamped line whose dispute has not arrived within 48 hours of the line's
   reaching the log lapses, and
   the deal goes on as if it had not been made.

A dispute counts from the gate's time on the stamp. The line's place in the
log fixes that time to within about a minute, so it cannot be backdated,
and it is visible to the seller and the paymaster at once, so it cannot be
held back in secret.

Limits:

- **Disputes only.** A refused dispute is the one case where refusing an
  entry moves money away from the party refused. Other deadlines stay hard.
- **Anyone can push lines into the log through the gate**, up to a limit
  for each sender. Who signs in has a share of stamps that strangers cannot
  use up; the share of those who do not is for when signing in fails.
- **Either party can have a deal's stamp tags stamped**, as both hold the
  key. So a tag may be stamped many times, once for each hash, and every
  such line counts from its own time: nobody can take another's place.
- **A stamp can never pass as a signature on a log state**: it is signed
  under its own label (`dulybound-gate/v1/stamp`).
- **Only the gate makes stamps.** The log takes no stamped line without the
  gate's signature, and the gate signs no state with a stamped line it did
  not make. So the log cannot invent or backdate a dispute either.
- **A faulty gate can stall the log.** So can a witness, by not signing.
- **Other relays are deferred.** A second relay would give the dispute a
  route that is not Dulybound's or by hand, but every party and the
  adjudicator would have to use it.

### 5. Deleting a deal's data

1. Dulybound deletes the deal's entries, content and key from the store.
2. The log is untouched. What remains for the deal are lines of a time and
   two values that look random and can no longer be linked to anything.
3. A party that kept its own copies and receipts can still prove them.

Public entries are deleted only for a whole identity at once, which is then
retired. The lines stay, with nothing served behind them. An indexer that
starts later counts differently from one that read them; that is accepted.

## The pieces

### The log

An append-only Merkle tree as in RFC 9162, SHA-256, published as static
files (C2SP tlog-tiles). This is the structure MTC's issuance log uses.

One log line per entry, fixed size:

```
version   1 byte    1 private entry, 2 stamped dispute, 3 public entry,
                    4 pause (see "Outages")
time      8 bytes   set by the log, UNIX milliseconds
tag      32 bytes   HMAC(deal key, deal id, entry number in the deal)
hash     32 bytes   HMAC(deal key, the signed entry)
```

Version 1 is a private entry's line. The public sees that there was an
entry and when. It cannot tell which lines belong to one deal, who wrote
them, or what they say.

Version 3 is a public entry's line: the same, but `hash` is the plain
SHA-256 of the signed entry, which the record serves to anyone. An outsider
checks the entry against the line, and its signatures against their issuers.
Public entries name their deal, so an outsider can follow a deal's public
entries but not find its private ones.

### Signed states and receipts

Taken from MTC and the C2SP specs it builds on, unchanged where possible:

- The log signs its state about once a second. The witness countersigns
  after checking that the new state extends the old (C2SP tlog-witness);
  the gate after checking every line (C2SP tlog-mirror).
- Signatures are **ML-DSA-44** over the `CosignedSubtree` structure
  (`subtree/v1`), which is what MTC and C2SP tlog-cosignature define.
- A receipt is MTC's standalone certificate with a deal entry in place of a
  certificate: a place in the log, a proof up to a signed state, and the
  signatures on that state. (MTC proves up to a signed subtree; with a state
  every second a whole state is enough, and a stock witness can sign it.)
- Later, MTC's **landmarks**: a signed state published rarely (say, daily)
  and shipped with the SDK. A receipt older than a landmark is then checked
  with hashes alone, no signatures. Not needed at first.

A verifier accepts a receipt signed by the log, a witness and the gate.

### Time

The log stamps each line. A witness's countersignature on a state carries
the witness's own time, so an entry's time is boxed in: after the state
before it, before the state that includes it. With states a second apart
the log cannot move an entry's time by more than that. Deadlines are judged
by the line's time.

The gate checks it before it signs: an entry is dated no earlier than the
log's last state the gate signed, no later than now, and in order, give or
take five minutes for clocks. A verifier refuses a receipt whose line is
dated after somebody signed for it.

### Outages

Deadlines wait while the log is down, and nobody's word is taken for it:

- With nothing new, the log has its state countersigned again every minute.
- When more than five minutes pass without that, the log adds a **pause**
  line (version 4) before it goes on: `time` is the end, the first 8 bytes of
  `tag` the start, the rest zeros.
- The gate signs a state with such a line only if it signed nothing itself
  from the start to the end. It is asked last of the countersigners, so what
  it signed is what was published. When the log asks it for its last
  signature, the gate signs no older state after that: the line is there for
  good, and must stay true.
- Anyone works out the same deadlines from the lines alone. A pause never
  moves money, it only gives time; at most 48 hours for one deadline, so that
  knocking the service over, or whoever runs it, cannot hold a deal for ever.

Not covered: the log works, but one party cannot reach it. For a dispute that
party has the gate's stamp; a late delivery has nothing.

### The past does not change

- Every state the gate and the witness sign must extend the one before:
  each keeps the last it signed, and the gate a copy of every line.
- The log's database refuses to change or delete a line, or to put one
  anywhere but at the end; the store's refuses the same for an entry that
  has its place. So a mistake in the code cannot do it either.
- What this rests on: that the log, the gate and the witness are not all
  changed together. While they run on one machine, who holds that machine
  holds all three.

### Entries

Typed, and only what a deal needs: `proposal`, `acceptance`, `withdrawal`,
`approved`, `declined`, `delivery`, `acknowledgement`, `changes`, `silence`, `dispute`,
`opened`, `response`, `ruling`, `paid`, `ended` and a few more, all listed in
[entries.md](entries.md). No paths, no general objects, no policies.

Entries written by services that say how a deal stands (`approved`, `paid`,
`unpaid`, `ended`, a ruling's direction) are public. A public entry can keep
part of its body private, as a salted hash. `approved` carries the parties'
signed proposal and acceptance, so the public can check that both agreed.

An entry holds the deal id, its kind, hashes of any content it refers to
(terms, a delivery), the signer's BrowserID certificate chain, and the
signature. Content is never in an entry.

The log gives each entry its number within the deal (decided: simpler than
having writers sign it). A deal's first entry is its proposal, and the deal
id is the proposal's hash, as now.

The rules the log applies on the way in are the deal's state machine: who
may write which kind, in which state, by which deadline. They are published
and deterministic, so anyone holding a deal can replay them and catch the
log accepting what it should have refused.

### The deal key

32 random bytes made by the proposer. Held by the parties, the services the
deal names, and the store. It makes the tags and hashes in the log
meaningless to everyone else, and it is what lets a party list its deal
from the public log.

Dulybound's log service sees entries and keys in the clear. That is the
same trust it has today as relay and store.

### The store

Entries, receipts, terms and delivered content. Not world-readable: only a
deal's parties and the services it names can read its data, proving who
they are with a BrowserID presentation, as now. It is an ordinary database
and object storage, and deletable. It is also where large deliveries go:
the relay carries a pointer, not the work.

Who can read what:

| data | Dulybound | parties and named services | the public |
|---|---|---|---|
| Log lines (time, tag, hash) | yes | yes | yes |
| Private entries, and the private half of public ones (money and schedule, hashes) | yes: it must apply the rules | yes | no |
| Public entries (parties, paymaster, adjudicator, outcome, price range) | yes | yes | yes, from `approved` |
| Content (full terms, deliveries) | yes by default | yes | no |

The store keeps content as it comes. (It holds the deal key as well, so
encrypting content under that key would keep nobody out.) So by default
Dulybound can read content, and parties do nothing special. That
matches what Dulybound does today (it shows both people their deal's
details, and its hosted agents handle the content in the clear), and it
lets an adjudicator read a disputed deal without a key hand-off.

**Sealed content** is possible without changing the record: the store never
needs to read content, because entries carry only its hash. A party would
encrypt content under a key the store does not hold and give that key to
the other party, and to the adjudicator on a dispute. Dulybound's web pages
could not show sealed content. Proposal: not in the first version, but
nothing in the formats should prevent it.

The store is not trusted to be honest, only to be there. Whatever it
returns is checked against the hashes in the entries, and the entries
against the log. If it withholds content, the parties' own copies still
verify (the SDK keeps what it sent and received).

Deleting from the store does not reach copies held by the other party or by
an outside paymaster or adjudicator. A deletion request has to be passed on
to the services the deal named.

### The countersigners

Two, with different jobs, as MTC has several cosigner roles. A verifier
requires both signatures on a receipt.

- **The witness** checks only that each log state extends the last. It is
  a stock C2SP tlog-witness, unchanged; litewitness (Go, ML-DSA-44) is the
  candidate. It holds one key and the last state it signed. Outside
  witnesses can be stock too.
- **The gate** is a C2SP tlog-mirror with two additions. A mirror receives
  and checks every log line before it signs, and serves its copy of the
  log. The additions: a `stamp` endpoint, a `find` endpoint, and one rule
  before signing, that every line it stamped more than a minute ago is in its
  copy. Nothing on the wire of either protocol changes.

The gate's copy is the public log only: lines of a time, a tag and a hash.
It holds no deal data. Whoever asks it for a deal's tags shows it that those
lines belong together, and from which address, but not whose deal it is or
what about; it does not log what it is asked. It is an independent place to list a deal from, and
an archive of the log outside Dulybound.

At first Dulybound runs one witness and one gate, on infrastructure apart
from the log's.

## Post-quantum

- **The log and witnesses:** ML-DSA-44 and SHA-256 from day one.
- **Party signatures:** BrowserID protocol v2 already signs with ML-DSA-44
  for issuers and agents, so an agent's entry and its certificates are
  post-quantum. The one classical signature that can appear in an entry's
  chain is a person's browser key (RSA-3072-PSS, because browsers cannot do
  ML-DSA yet), which signs the grant to their agent. The log covers that:
  an entry's place and time are fixed by post-quantum signatures, so an RSA
  signature that was sound when logged stays good evidence later. Entries
  name their algorithm, as BrowserID keys do.
- **Keys and content:** HMAC-SHA-256 and a 256-bit symmetric cipher. Deal
  keys travel over TLS; if they are ever wrapped for a recipient, with
  ML-KEM.

## What is kept, what goes

Kept: BrowserID identities and grants, and the agreement rules.

Written fresh on the record, on one SDK ([architecture.md](architecture.md)):
the paymaster, the adjudicator, the indexer, the relay and the MCP server.
The indexer reads public entries, like anyone can.

Gone for Dulybound: the SBO daemon, Avail and TurboDA, preconfirmations,
provisional approvals, attestations, the manager as a web service, the forum
on the record.

SBO and mingo are not touched by this. Nothing is carried over: there are
only test deals, so the record starts with empty databases.

## Stack

- **Rust**, one workspace: `log` (accept, order, sign, publish), `store`,
  `gate`, `verify` (library). One binary can run log and store at first.
- **Building blocks** (checked 2026-12-18):
  - C2SP specs, all tagged: tlog-tiles v1.0.0, tlog-checkpoint v1.1.0,
    signed-note v1.1.0, tlog-witness v1.1.0 (has `sign-subtree`),
    tlog-cosignature v1.1.0 (has ML-DSA-44 over `subtree/v1`). tlog-mirror
    is v0.1.0: early, and may change under us.
  - Cloudflare's `azul` repository (BSD-3-Clause, active) has plain Rust
    library crates for all of it, with no tie to Cloudflare Workers:
    `tlog_core` (tree maths and MTC subtree proofs), `tlog_tiles`,
    `tlog_checkpoint`, `signed_note`, `tlog_cosignature` (Ed25519 and
    ML-DSA-44), `tlog_witness`, `tlog_mirror` (wire format). Several are
    not published to crates.io, so they would be git dependencies pinned to
    a commit. They use the same `ml-dsa` crate as browserid-core.
  - The witness is **litewitness** v0.11.0 (Go, BSD-3-Clause), as it comes:
    SQLite, ML-DSA-44 keys through its own key agent, logs registered with
    `witnessctl`. Tried 2026-12-18: it registers a log whose own key is
    ML-DSA-44 and countersigns our states with ML-DSA-44, so no classical
    signature is needed anywhere (`crates/record-log/tests/litewitness.rs`).
  - No ready-made mirror to run: Cloudflare's is bound to Workers, and
    torchwood has none. The gate is ours, on the `azul` crates.
- **SQLite** for the log's working state (one writer by design) and the
  store; **S3-compatible object storage** for the published log files and
  for content.
- **JS verifier** in the agreements SDK: check a receipt, list a deal.
- Deployed like the other apps: image built in CI, staged, promoted.

## As built so far

2026-12-18. The log, the store, the witness and the gate run on staging.
Where the code is behind this design:

- **The gate fetches the log's lines** (`GET /v1/lines`) and checks them
  against the state it is asked to sign. tlog-mirror has the log send them
  (`add-entries`). What is checked is the same; the wire is not yet
  tlog-mirror's.
- **An agent signs in to the gate as it does to the log**, with a
  presentation for the log's address, as its person has not consented to
  one for the gate's. For the few minutes that is good, whoever runs the
  gate could read that agent's deals with it.
- **The gate does not serve its copy** yet.
- **The gate hands lines to the log with a token** the log gave it.
- **A stamped line's hash is of the dispute entry, not its signed form**, so
  the buyer's agent can sign the dispute again when the log takes it. This
  one is a change to the design, not a gap.

## Open questions

1. **Several gates or witnesses.** With more than one, which must sign a
   receipt, and whether a buyer's stamp from one gate binds the others.
2. **Checking absence at scale.** Listing a deal means looking for a tag in
   the public log. Fine by scanning while the log is small; later it needs
   an index a verifier can check.
3. **How much of MTC's wire format to copy.** MTC-07 is a draft (October
   2026) and treats the C2SP specs as informative. Proposal: follow C2SP
   tlog-tiles, tlog-witness, tlog-mirror and tlog-cosignature exactly, copy
   MTC's proof layout for receipts, and pin the versions. The stamp is
   ours: no spec defines one.
4. **Who may open a deal.** Today anyone can write to SBO. Here Dulybound
   decides who gets in; the rule should be written down.

## Decided

Dan, 2026-12-18:

- The log orders entries, within a deal and overall.
- The log holds only hashes; entries and content live in the store, which
  only a deal's parties and named services can read.
- Outside paymasters and adjudicators are first-class; they trust Dulybound
  for order.
- A refused dispute goes through the gate, which makes the log carry it
  (flow 4). A stock witness beside it. Neither holds deal data.
- A paymaster waits a few minutes past the deadline before charging on
  silence. A stamped line lapses if its dispute has not reached the
  adjudicator in 48 hours.
- Other relays are deferred.
- The forum is not part of the record.
- One witness and one gate at first, run by Dulybound.
- No migration from SBO.
- Some entries are public, from `approved`, carrying the parties' signed
  entries; never terms or prices. Reputation is worked out from them by
  anyone.
- Deleting public entries is all or nothing for an identity. Withholding by
  Dulybound is not guarded against.
- No sealed content in the first version.

## Sources

- Merkle Tree Certificates, draft-ietf-plants-merkle-tree-certs-07:
  https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-07.html
- C2SP tlog-cosignature: https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md
- C2SP tlog-witness: https://github.com/C2SP/C2SP/blob/main/tlog-witness.md
- C2SP tlog-tiles: https://github.com/C2SP/C2SP/blob/main/tlog-tiles.md
- C2SP tlog-mirror: https://github.com/C2SP/C2SP/blob/main/tlog-mirror.md
- Cloudflare azul (Rust tlog crates): https://github.com/cloudflare/azul
- torchwood / litewitness: https://github.com/FiloSottile/torchwood
