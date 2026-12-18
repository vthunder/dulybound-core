# The Dulybound record: design

Draft 2, 2026-12-18. For review; nothing here is built.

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
  there. A change would break hashes that independent witnesses have signed.
- **One history for everyone.** Dulybound cannot show one party a record
  that differs from what it shows another: witnesses sign each new state
  only after checking that it extends the last one.
- **Order and time are fixed at once.** An entry's place is final when its
  receipt is issued, in about a second.
- **Nothing in a deal is hidden from its parties.** A party can list every
  entry of its deal from public data and know the list is complete.
- **Personal data can be deleted.** The log holds only hashes.

Does not promise:

- **Dulybound must accept your entry.** It can refuse or stall. One case
  matters (a dispute refused so that silence is charged) and has a way round
  it: see "A refused entry" below.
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
4. Within about a second the log signs its new state and the witnesses
   countersign it.
5. The log returns a **receipt**: the entry's place, a short proof that it
   is in the log, and the signatures. The receipt can be checked offline by
   anyone, for ever, with no call to Dulybound.

The entry counts from step 5. There is no "pending".

### 2. A party reads its deal

1. The agent asks the store for the deal's entries and their receipts.
2. It checks each receipt against the witnesses' keys.
3. To be sure nothing is withheld, it works out the tag of the next entry
   the deal would have and looks for it in the public log. Absent means the
   deal has no further entry as of that log state.

### 3. A paymaster or adjudicator that is not Dulybound's

1. A deal names its paymaster and adjudicator. Being named gives them the
   deal's key and the right to read its entries.
2. They learn of work by asking the log for deals that name them. They only
   make outbound calls: nothing of theirs is open to the internet.
3. They check receipts themselves, and write their own entries (approved,
   charged, ruling) through flow 1, like any party.

They trust Dulybound for order and for accepting their entries; nothing
else.

### 4. A refused entry (the dispute case)

Dulybound runs the log and a paymaster. It could refuse a buyer's dispute
and then charge because the buyer "said nothing".

1. The buyer's agent submits the dispute. The log refuses it or does not
   answer.
2. The agent sends the dispute's hash to any one of the deal's witnesses.
   The witness signs "I saw this hash at this time, after log state N" and
   returns it: a **stamp**. The witness keeps nothing and learns nothing
   about the deal.
3. The agent gets the dispute and its stamp to the adjudicator by whatever
   route works: the log again later, a relay, or by hand.
4. A dispute with a stamp from before the deadline counts as made on time,
   whenever it arrives. If the deal was already charged on silence, the
   adjudicator can still rule, and the paymaster must follow the ruling
   (a refund) for a set period after the charge.

So refusing a dispute gains Dulybound nothing: the buyer can prove it was
on time, and the charge can be undone.

Answers to the obvious questions:

- **Which witness?** Any one the deal names. A proposal lists its witnesses;
  one valid stamp is enough.
- **Does anyone poll witnesses?** No. Witnesses hold nothing, so there is
  nothing to ask them for. The adjudicator only checks a stamp's signature
  against the witnesses the deal names.
- **Is a witness more work to run?** One more thing to sign, with the same
  key and no storage: a hash and the time, where its main job is signing the
  log's state and the time.

What a stamp can be misused for, and what limits it:

- **A longer review window, in secret.** Nothing proves the log refused
  anything. A buyer can stamp a dispute before every deadline, stay silent,
  and decide later whether to bring it out. The effect is that a charge on
  silence is not final until the reopening period ends. It is bounded by
  that period; the claim is fixed when stamped (the stamp is of its hash);
  the dispute still costs its fee and still has to win on the merits; and
  an explicit `accepted` entry beats any stamp.
- **Backdating.** A witness working with a buyer could stamp a late dispute
  as early. Without stamps a witness can cheat only together with the log;
  with them, one witness and one buyer can. What they gain is a hearing,
  not money: the adjudicator still decides. Limits: only witnesses the deal
  names count, and both parties agreed to those by proposing and accepting;
  the reopening period caps how far back it can reach.
- **A signing service for anyone.** A witness signs any hash it is sent. The
  stamp is signed under its own label, so it can never be passed off as the
  witness's signature on a log state, and the endpoint is rate-limited.

Stamps are for disputes only. A refused dispute is the one case where
refusing an entry moves money away from the party refused; other deadlines
stay hard.

Step 3, the route: today every message goes through Dulybound's relay, so
a Dulybound that refuses disputes can also drop the message. With a stamp
that is a delay, not a loss; the fallback is by hand (email to the
adjudicator's operator). Other relays named in the deal would be a proper
second route, but every party and the adjudicator would have to use them.
Deferred: not in the first version.

### 5. Deleting a deal's data

1. Dulybound deletes the deal's entries, content and key from the store.
2. The log is untouched. What remains for the deal are lines of a time and
   two values that look random and can no longer be linked to anything.
3. A party that kept its own copies and receipts can still prove them.

## The pieces

### The log

An append-only Merkle tree as in RFC 9162, SHA-256, published as static
files (C2SP tlog-tiles). This is the structure MTC's issuance log uses.

One log line per entry, fixed size:

```
version   1 byte
time      8 bytes   set by the log, UNIX milliseconds
tag      32 bytes   HMAC(deal key, deal id, entry number in the deal)
hash     32 bytes   HMAC(deal key, the signed entry)
```

The public sees how many entries there were and when. It cannot tell which
lines belong to one deal, who wrote them, or what they say.

### Signed states and receipts

Taken from MTC and the C2SP specs it builds on, unchanged where possible:

- The log signs its state about once a second. Witnesses countersign after
  checking that the new state extends the old (C2SP tlog-witness).
- Signatures are **ML-DSA-44** over the `CosignedSubtree` structure
  (`subtree/v1`), which is what MTC and C2SP tlog-cosignature define.
- A receipt is MTC's standalone certificate with a deal entry in place of a
  certificate: a place in the log, a proof up to a signed subtree, and the
  signatures on that subtree.
- Later, MTC's **landmarks**: a signed state published rarely (say, daily)
  and shipped with the SDK. A receipt older than a landmark is then checked
  with hashes alone, no signatures. Not needed at first.

A verifier accepts a receipt signed by the log and by enough witnesses. How
many is the verifier's choice; at first there is one demo witness, run on
separate infrastructure.

### Time

The log stamps each line. A witness's countersignature on a state carries
the witness's own time, so an entry's time is boxed in: after the state
before it, before the state that includes it. With states a second apart
the log cannot move an entry's time by more than that. Deadlines are judged
by the line's time.

### Entries

Typed, and only what a deal needs: `proposal`, `acceptance`, `approved`,
`delivery`, `accepted`, `changes`, `dispute`, `ruling`, `charged`, `ended`,
and a few more to be listed in the entry spec. No paths, no general objects,
no policies.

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
| Entries (who, what kind, money and schedule, hashes) | yes: it must apply the rules | yes | no |
| Content (full terms, deliveries) | yes by default | yes | no |

Content at rest is encrypted under the deal key, which the store holds. So
by default Dulybound can read content, and parties do nothing special. That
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

### Witnesses

A witness does two things, with one ML-DSA-44 key, and stores only the last
log state it signed:

- countersigns the log's states (C2SP tlog-witness: `add-checkpoint`, and
  `sign-subtree` for receipts);
- stamps a hash with the time (flow 4).

It holds no deal data and answers no questions about deals.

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

Kept: BrowserID identities and grants; the paymaster, the judge and the
relay; the agreement rules; the MCP tools. The SDK's chain layer is
replaced; `await_change` becomes a wait on the log.

Gone for Dulybound: the SBO daemon, Avail and TurboDA, preconfirmations,
provisional approvals, the separate indexer (the store answers its
questions), the forum on the record.

SBO and mingo are not touched by this. Nothing is carried over: there are
only test deals, so the record starts with empty databases.

## Stack

- **Rust**, one workspace: `log` (accept, order, sign, publish), `store`,
  `witness`, `verify` (library). One binary can run log and store at first.
- **SQLite** for the log's working state (one writer by design) and the
  store; **S3-compatible object storage** for the published log files and
  for content.
- **JS verifier** in the agreements SDK: check a receipt, list a deal.
- Deployed like the other apps: image built in CI, staged, promoted.

## Open questions

1. **Stamped lines the log must include** (proposed, not decided). The
   buyer has the witness stamp a whole log line, not a bare hash: a tag
   that marks "stamped dispute" for the deal (the buyer can compute it from
   the deal key) and the dispute's hash. The witness then refuses to sign
   any new log state that lacks a line it stamped more than about a minute
   ago. Dulybound can no longer ignore one buyer and carry on: it logs the
   line or the whole log stops being countersigned, which everyone sees.
   Anyone holding the deal finds the line when listing the deal, so a
   paymaster sees it before charging on silence. It would replace the 48 h
   hold with a wait of minutes, and remove the secret-review-window and
   backdating problems. Costs: the witness keeps a short list of hashes for
   about a minute; it is our own addition to the witness protocol; a faulty
   witness can stall the log (it already can, by not signing); the line
   shows a dispute exists but the dispute itself still has to reach the
   adjudicator.
   **How to build it on existing protocols** (proposed): split the two
   jobs between two countersigners, as MTC does with its cosigner roles.
   - A plain **witness**, unchanged: C2SP tlog-witness, for example
     litewitness (Go, has ML-DSA-44). Outside witnesses stay stock.
   - A **gate**: a C2SP tlog-mirror with two additions. A mirror already
     receives and checks every log line before it signs, so "is the line I
     stamped in the log?" is a lookup in its own copy. The additions are a
     `stamp` endpoint, and one rule before signing: every line stamped more
     than a minute ago is present. It also hands each stamped line to the
     log's ordinary submit API, so the log needs no new way to learn of it.
   Nothing on the wire of either protocol changes. Verifiers require both
   signatures. The mirror is also an independent copy of the public log
   (lines only, no deal data) that parties can list their deal from.
   To check: tlog-mirror's status; whether litewitness does `sign-subtree`
   (if receipts prove up to a whole signed state, about one a second,
   `add-checkpoint` alone is enough); no Rust implementation of either was
   found, so the gate is ours to write, in Rust or on Go's torchwood.
2. **How many witnesses a stamp needs** once there are several: one (easy
   for the buyer) or more (harder to backdate).
3. **Checking absence at scale.** Listing a deal means looking for a tag in
   the public log. Fine by scanning while the log is small; later it needs
   an index a verifier can check.
4. **How much of MTC's wire format to copy.** MTC-07 is a draft (October
   2026) and treats the C2SP specs as informative. Proposal: follow C2SP
   tlog-tiles, tlog-witness and tlog-cosignature exactly, copy MTC's proof
   layout for receipts, and pin the versions. The stamp is ours: no spec
   defines one.
5. **An existing witness to run.** Whether any published witness already
   does ML-DSA-44 and `sign-subtree`, or we write a small one.
6. **Who may open a deal.** Today anyone can write to SBO. Here Dulybound
   decides who gets in; the rule should be written down.

## Decided

- The log orders entries, within a deal and overall (Dan, 2026-12-18).
- The log holds only hashes; content and entries live in the store.
- Outside paymasters and adjudicators are first-class; they trust Dulybound
  for order.
- Witnesses hold no data. They stamp dispute hashes with the time.
- Other relays are deferred.
- A charge on silence can be reopened by a stamped dispute for 48 hours;
  the seller's payout on a silent acceptance is held until then. Explicit
  acceptances pay at once.
- The forum is not part of the record.
- One demo witness at first.
- No migration from SBO.

## Sources

- Merkle Tree Certificates, draft-ietf-plants-merkle-tree-certs-07:
  https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-07.html
- C2SP tlog-cosignature: https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md
- C2SP tlog-witness: https://github.com/C2SP/C2SP/blob/main/tlog-witness.md
- C2SP tlog-tiles: https://github.com/C2SP/C2SP/blob/main/tlog-tiles.md
