# The Dulybound record: design

Draft 1, 2026-12-18. For review; nothing here is built.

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

1. The agent signs an entry (say, an acceptance) with its BrowserID key and
   sends it to the log.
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
2. The agent hands the signed dispute to one of the deal's witnesses. The
   witness stamps the time, keeps it, and returns a signed note saying so.
3. Before a paymaster charges on silence, or an adjudicator rules, it asks
   the deal's witnesses whether they hold anything for the deal, and gets a
   signed answer.
4. A held dispute counts from the witness's time, as if the log had taken
   it. A `charged` entry made on silence cites the witnesses' "nothing held"
   answers, so anyone with the deal can check the paymaster asked.

A witness already has to be reachable (the log calls it), so this adds no
new server anywhere. Adjudicators and paymasters stay outbound-only.

"Directly" could mean other things; the options, and why this one:

| option | adjudicator needs | weakness |
|---|---|---|
| Adjudicator serves an API | a public server | more to deploy; ruled out |
| Second message relay, named in the deal | to poll it | someone must run it; proves delivery but not time |
| **Witness keeps refused entries** | to ask witnesses | the witness sees the entry |
| Witness only stamps the time; delivery by any route later | nothing new | the charge may already have happened, so it needs an undo period |

The witness option is the second relay in its smallest form, run by someone
who is already there. If relays are opened up later, a deal would name its
relays the same way it names its witnesses, and this flow would not change.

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

The log gives each entry its number within the deal. A deal's first entry
is its proposal, and the deal id is the proposal's hash, as now.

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

Entries, receipts, terms and delivered content, readable by a deal's
parties and named services (BrowserID presentation, as now). Ordinary
database and object storage; deletable. Content is encrypted under the deal
key. This is also where large deliveries go: the relay carries a pointer,
not the work.

### Witnesses

A witness implements C2SP tlog-witness (`add-checkpoint`, and
`sign-subtree` for receipts), plus the small keep-and-answer service of
flow 4. It holds one ML-DSA key and the last state it signed.

## Post-quantum

- **The log and witnesses:** ML-DSA-44 and SHA-256 from day one. No
  classical signatures to migrate later.
- **Party signatures:** whatever BrowserID certificates use (Ed25519 today).
  An entry's place and time are fixed by post-quantum signatures, so a
  classical signature that was sound when logged stays good evidence after
  such signatures can be forged. Moving BrowserID keys to ML-DSA is its own
  work, and the entry format names the algorithm so it needs no change here.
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

SBO and mingo are not touched by this.

## Stack

- **Rust**, one workspace: `log` (accept, order, sign, publish), `store`,
  `witness`, `verify` (library). One binary can run log and store at first.
- **SQLite** for the log's working state (one writer by design) and the
  store; **S3-compatible object storage** for the published log files and
  for content.
- **JS verifier** in the agreements SDK: check a receipt, list a deal.
- Deployed like the other apps: image built in CI, staged, promoted.

## Open questions

1. **Who assigns an entry's number in its deal?** Above, the log does. If
   the writer signed the number, the log could not reorder within a deal,
   but two parties writing at once would collide and one would retry.
2. **What may a witness see?** In flow 4 it sees a refused entry, which
   names its signer. It could instead hold it encrypted to the adjudicator.
3. **Checking absence at scale.** Listing a deal means looking for a tag in
   the public log. Fine by scanning while the log is small; later it needs
   an index a verifier can check.
4. **How much of MTC's wire format to copy.** MTC-07 is a draft (October
   2026) and treats the C2SP specs as informative. Proposal: follow C2SP
   tlog-tiles, tlog-witness and tlog-cosignature exactly, copy MTC's proof
   layout for receipts, and pin the versions.
5. **An existing witness to run.** Whether any published witness already
   does ML-DSA-44 and `sign-subtree`, or we write a small one.
6. **Old deals.** Whether deals on SBO are carried over or left to finish
   there.
7. **Who may open a deal.** Today anyone can write to SBO. Here Dulybound
   decides who gets in; the rule should be written down.

## Sources

- Merkle Tree Certificates, draft-ietf-plants-merkle-tree-certs-07:
  https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-07.html
- C2SP tlog-cosignature: https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md
- C2SP tlog-witness: https://github.com/C2SP/C2SP/blob/main/tlog-witness.md
- C2SP tlog-tiles: https://github.com/C2SP/C2SP/blob/main/tlog-tiles.md
