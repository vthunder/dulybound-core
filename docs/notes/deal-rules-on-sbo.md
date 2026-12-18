# What a deal consists of today (on SBO)

An inventory of browserid-pay at commit 1c72475, taken 2026-12-18, so the
record's entry spec carries every rule over. Paths are in that repository.
Escrow (v 1) is retired and left out.

## Entries

Every object lives under `/agreements/<id>/<writer>/`; anyone may create only
under their own segment; nothing is updated; 64 KB cap.

**Deal id:** `"agr_" + base64url(sha256(JCS(proposal payload)))` (RFC 8785).
The proposal has no `id` member; every other entry carries `id`
(`crates/chain/src/agreement.rs:29-39`).

**Terms commitment** (`crates/chain/src/terms.rs`): `H(x) = "sha256:" +
hex(sha256(JCS(x)))`. money = `{v, salt: money_salt}` plus whichever of
`price, fees, contribution, latest_deadline_at, payment, schedule` are
present; rest = the terms minus `money_salt` and those six; commitment =
`H({money: H(money), rest: H(rest)})`. `salt` is 32 random bytes;
`money_salt = base64url(sha256("agreement.v1 money salt" ‖ salt))`.

| Entry | Writer | Payload |
|---|---|---|
| `proposal` | proposer | `v:2, mode: commitment\|public, commitment` or `terms`, `parties{proposer,acceptor}`, `roles{payer,payee}` (the two parties, different), `adjudicator`, `paymaster`, `contribution`, `fees{paymaster,adjudicator}`, `payment`, `schedule{deliver_secs,review_secs,max_revisions}`, `expires_at` |
| `acceptance` | acceptor | `{v:1, id}` |
| evidence `ev_<random>` | payer or payee | `{v:1, id, kind, by, note? \| note_sealed?, …}`; `by` = writer |
| `approved` | paymaster | `{v:2, id, held, hold_expires_at?}` |
| `paid` | paymaster | `{v:2, id, accepted: acknowledged\|silence\|ruled, late, value_band, currency}` |
| `failed` | paymaster | `{v:2, id}` |
| `unpaid` | paymaster | `{v:2, id, debtor, creditor, value_band, currency, ruled}` |
| `settled` | paymaster | `{v:2, id}` (a debt was paid; only after `unpaid`) |
| `refunded` | paymaster | `{v:2, id}` (a captured hold refunded after a ruling for the payer) |
| `adjudicator` | paymaster | `{v:1, id, from, to, at}` (the swap) |
| `opened` | adjudicator | `{v:1, id, window_secs}` |
| `ruling` | the adjudicator currently named | sealed: `{v:2, id, outcome: payee\|payer\|split, considered{through, opened:[commitments]}, sealed{scheme, commitment, parties?, paymaster, paymaster_key}}` |

`chargeback_opened` / `chargeback_won` / `charged_back` are specified and
read by the indexer; no paymaster code writes them.

Sealed ruling plaintext: `{v:2, id, salt, outcome, split?{payee,payer}, fee:
payer|payee|escrow, reasoning, late_party, partial}`. The parties' copy is
sealed to an ML-KEM key derived from `terms.salt`; the paymaster's to the
`sealing_key` in its listing. In v 2 the fee falls on the side ruled against
(on a split, the side that gets less).

Evidence kinds:

| kind | by | extra |
|---|---|---|
| `delivery` | payee | `commitment` = sha256 of the content (a string as UTF-8, JSON as JCS), `obligation?`, `content?` (public only) |
| `acknowledgement` | payer | `ok` (true; false is ignored in v 2) |
| `changes` | payer | note required |
| `dispute` | either | note |
| `response` | the other party | note; also "finished answering" |
| `replace_adjudicator` | either | `adjudicator` |
| `handoff` | provider | `commitment`, `manifest`, `obligation?` |
| `receipt` | receiver | `handoff` (evidence id), `ok`, `reason?`, `obligation?` |

Attestations outside the deal: the paymaster writes `agreement:settled` and
`agreement:debt`; the adjudicator `agreement:ruled`.

## The clock (`crates/paymaster/src/deals.rs`)

- A = the `approved` entry's time and place.
- `clock` (549-592) walks evidence in record order after A. An entry past
  the current deadline ends the walk: the round was already decided.
  - `dispute` by either party → Disputed(t).
  - `delivery` by the payee while awaiting → review starts.
  - `acknowledgement` by the payer while reviewing → Accepted(acknowledged).
  - `changes` by the payer while reviewing, while counted < `max_revisions`
    → a new round from that entry's time; beyond that it is ignored.
  - Then, against now: awaiting past `start + deliver_secs` → Missed;
    reviewing past `delivery + review_secs` → Accepted(silence).
- `decide` (655-736): Accepted → charge; Missed → ended, hold released, no
  entry; Disputed → state disputed.
- While disputed: a ruling counts only from the adjudicator currently
  named, after the dispute. Charge: `payee` → full price, `payer` → 0,
  `split` → `split.payee` (the two sum to the price). If both parties'
  latest `replace_adjudicator` name the same identity and the ruling window
  has passed, the paymaster writes `adjudicator`.
- A hold still active within a day of its expiry is captured.
- `charge` (812-1023): the payer pays price + paymaster fee + contribution
  + the adjudicator fee if it falls on the payer; the payee gets the price
  less the card fee, less the adjudicator fee if it falls on the payee.
  Writes `paid`; or `failed` on the first failure, `unpaid` once 7 days
  have passed since, `settled` once the debt clears. `paid.late` if a
  `failed` came first.
- Approval (349-499): `deliver_secs`, `review_secs` > 0; `max_revisions`
  0-10; a held deal needs `(deliver+review)*(1+max_revisions) + 86400 ≤
  hold_secs`. The payer's person (the grantor on its proposal or
  acceptance) must be the account charged.
- A contract: proposal, then acceptance, with the acceptance's time ≤
  `expires_at`.

Adjudicator (`crates/judge/src/main.rs:435-513`): opens a case when it is
the named adjudicator, the deal is approved, a dispute came after the
approval with no `paid` before it, and it holds terms matching the
commitment. A ruling is due once the other party's first `response` is in,
or the response window has passed.

## Public and private

Public on the proposal: parties, roles, adjudicator, paymaster, fees,
contribution, payment, schedule, expires_at, commitment. Private: price,
title, description, obligations, the salts. The paymaster is shown only
the money part and the hash of the rest. The record shows the price only as
`value_band` on `paid` and `unpaid`.

## Who wrote it

The daemon attributes each object: `creator` is the writer, `grantor` the
person whose grant it was written under. Readers trust an entry only at its
writer's place with creator = the expected writer.

A client writes with a warrant for `action:post` and `path:/agreements/**`
(and others) for audience = the repository, an assertion with its access
key, and a presentation of 4 objects (`access_cert~assertion~warrant~
config_cert`; 7 for a managed agent), signing the envelope with the access
key (`sdk/agreements/src/envelope.mjs`). Services sign the same way.

## Oddities to settle, not carry over

- Evidence in the approval's own block does not count (the test is
  `block > A_block`), though comments say it does.
- The paymaster wants a ruling strictly after the dispute; the SDK allows
  the same block.
- The adjudicator does not check that a dispute came before the deadline;
  the paymaster does.
- The adjudicator takes the other party's first `response` without
  checking it came after the dispute.
- The SDK's `status` treats a deal as accepted on order alone, without the
  expiry check.
- Missed delivery writes no entry.

## What the indexer derives

A row per deal (parties, adjudicator, each entry's place and time, the
clock's next deadline and who it waits on, revisions, hold, paid, debt,
refund, value band); a reputation scorecard (completion, dispute record,
responsiveness, promptness, tenure); identity sightings, the agent
directory, stats, attestations, provider listings, inbox, forum.
