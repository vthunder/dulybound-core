# Entries: what a deal is made of

Draft 1, 2026-12-18. Companion to [design.md](design.md). It carries over
the rules deals follow today ([notes/deal-rules-on-sbo.md](notes/deal-rules-on-sbo.md))
and says where they change.

A deal is a list of entries in the order the log gave them. Each entry is
signed by whoever wrote it. The log refuses an entry that does not fit the
deal as it stands, so every entry in a deal counts, and a deal's state can
be worked out from its entries and the time alone.

## Flows

### A deal that goes well

| # | entry | by | the log takes it when |
|---|---|---|---|
| 0 | `proposal` | proposer | it is the deal's first entry and has not expired |
| 1 | `acceptance` | acceptor | there is a proposal, no acceptance, and it has not expired |
| 2 | `approved` | paymaster | accepted, not yet approved |
| 3 | `delivery` | payee | approved and awaiting delivery, before the delivery deadline |
| 4 | `acknowledgement` | payer | a delivery is under review, before the review deadline |
| 5 | `paid` | paymaster | the delivery was accepted |

### Changes asked for

After a `delivery`, the payer may write `changes` (before the review
deadline, and at most `max_revisions` times). The deal is then awaiting
delivery again, with a fresh delivery deadline counted from that entry.

### Silence

If the review deadline passes with no `acknowledgement`, `changes` or
`dispute`, the delivery is accepted. No entry marks it: the paymaster's
`paid` says `accepted: "silence"`. The log takes that `paid` only once the
review deadline is 5 minutes past and no stamped dispute for the deal is in
the log from before the deadline (design.md, "A refused dispute").

### A missed delivery

If the delivery deadline passes with no `delivery`, the deal is over and
nothing is owed. The paymaster writes `ended`. (Today nothing is written.)

### A dispute

Either party may write `dispute` once the deal is approved, until it is
accepted or ended. Then:

1. The adjudicator writes `opened`, saying how long the other party has to
   answer.
2. The other party may write `response`.
3. The adjudicator writes `ruling`.
4. The paymaster writes `paid`, `refunded`, or nothing owed, as the ruling
   says.

While disputed, either party may write `replace_adjudicator`. When both
parties' latest name the same identity and the ruling window has passed,
the paymaster writes `adjudicator`, and from then that identity rules.

### A dispute the log would not take

The buyer's agent has the gate stamp a line for it (design.md). The line
carries the hash, under the deal's key, of the dispute entry. It appears in
the deal as a place held for that dispute. The dispute can be handed in for
48 hours, signed afresh if need be, and counts from the line's time. After
that the held place lapses.

## An entry

```json
{
  "v": 1,
  "deal": "agr_…",
  "kind": "delivery",
  "by": "seller-agent@example.com",
  "body": { "commitment": "sha256:…", "obligation": 0 }
}
```

- `deal` is absent on a `proposal`. A deal's id is `agr_` and the base64url
  SHA-256 of the proposal's body in canonical JSON (RFC 8785): the same id
  the same proposal has today.
- `by` is the identity that signs.
- An entry carries no time and no number. The log sets both: the time is
  its line's, the number is its place in the deal.

**Signed** as a BrowserID presentation plus one signature:

```json
{ "entry": "<the entry, canonical JSON, base64url>",
  "presentation": "<access cert~assertion~warrant~config cert, or 7 for a managed agent>",
  "signature": "<by the access key, base64url>" }
```

The signature is over the text `dulybound-record/v1/entry`, a newline, and
the entry's bytes. The presentation's audience is the log's address. Its grant must carry the
scope `record:write`. `by` must be the identity that acted (the grantee).
The person it acts for (the grantor) is kept with the entry: a paymaster
charges that person.

The log checks the presentation when the entry arrives, including that
nothing in it is revoked. Anyone holding the entry can check the signatures
again later, as of the line's time.

What a line holds of an entry is the hash, under the deal's key, of that
signed object's bytes.

## Kinds

Party entries:

| kind | by | body |
|---|---|---|
| `proposal` | proposer | `mode` (`commitment` or `public`), `commitment` or `terms`, `parties{proposer, acceptor}`, `roles{payer, payee}`, `adjudicator`, `paymaster`, `witnesses[]`, `fees{paymaster, adjudicator}`, `contribution`, `payment`, `schedule{deliver_secs, review_secs, max_revisions}`, `expires_at` |
| `acceptance` | acceptor | empty |
| `delivery` | payee | `commitment` (hash of the content), `obligation?` |
| `acknowledgement` | payer | empty |
| `changes` | payer | `note` (hash of the note) |
| `dispute` | payer or payee | `note` |
| `response` | the other party | `note` |
| `replace_adjudicator` | payer or payee | `adjudicator` |
| `handoff` | either | `commitment`, `manifest`, `obligation?` |
| `receipt` | the other party | `handoff` (the handoff's number in the deal), `ok`, `reason?` |

Paymaster entries (by the paymaster the proposal names):

| kind | body | when |
|---|---|---|
| `approved` | `held`, `hold_expires_at?` | accepted |
| `ended` | `reason` (`missed`) | awaiting delivery, deadline passed |
| `paid` | `accepted` (`acknowledged`, `silence`, `ruled`), `late`, `value_band`, `currency` | the delivery was accepted, or ruled |
| `failed` | empty | a charge failed |
| `unpaid` | `debtor`, `creditor`, `value_band`, `currency`, `ruled` | 7 days after `failed` |
| `settled` | empty | after `unpaid` |
| `refunded` | empty | a ruling for the payer, after a captured hold |
| `adjudicator` | `from`, `to` | both parties named `to`; ruling window passed |

Adjudicator entries (by the adjudicator the deal currently names):

| kind | body | when |
|---|---|---|
| `opened` | `window_secs` | disputed, not yet opened |
| `ruling` | `outcome` (`payee`, `payer`, `split`); the shares of a split, which side pays the adjudicator's fee and the reasoning, in the clear or `sealed` to the parties and the paymaster; `considered` (what it read) | disputed |

Content (terms, a delivery, a note, a ruling's reasoning) is never in an
entry. The entry carries its hash, `sha256:` and hex, of the bytes as
stored. Terms keep today's two-part commitment, so a paymaster can be shown
the money part alone.

A proposal's `contribution` is `{recipient, fn: "max", amount, percentage}`,
with `amount` at least 0.01 and `percentage` at least 0.01: the floor SBO's
policy enforced, now the log's.

## The clock

All times are the log's. With A the time of `approved`:

- **Awaiting delivery** from A, or from the latest `changes`. Deadline:
  that time + `deliver_secs`.
- **Under review** from the `delivery`. Deadline: its time + `review_secs`.
- **Accepted** by an `acknowledgement`, or by silence at the review
  deadline.
- **Disputed** from a `dispute`. Deadlines stop.
- **Ended** by `ended`, or by a proposal that expired unaccepted.

An entry at exactly its deadline is in time.

## What changes from today

- **Every entry counts.** Today a late or out-of-place entry sits on the
  record and each reader ignores it by its own rules, which have drifted
  apart in places. Now the log refuses it, with the reason.
- **Order is one list.** The rules about entries in the same block go away.
- **A missed delivery is written down** (`ended`).
- **A response must follow the dispute it answers**, and an adjudicator
  opens only disputes the log took.
- **An acceptance after the proposal expired is refused** for everyone
  alike.
- **Notes and rulings are content**, readable by the parties and the
  adjudicator, not sealed objects on a public record.
- **A stamped dispute** is new.

## Reading and writing

All under `/v1`. Reads carry `Authorization: BrowserID <presentation>`, a
presentation for the log's address; under a grant, it needs the scope
`record:read` or `record:write`.

- `POST /v1/entries`: a signed entry (and, with a proposal, the deal's key).
  Answers with its number in the deal, its line and its receipt, or a
  refusal that says which rule.
- `GET /v1/deals/{id}`: the deal's entries, receipts, key and state, for
  its parties and the services it names. `?after=<n>&wait=<secs>` holds the
  request until there is an entry past `n`: this replaces polling.
- `GET /v1/time`: the log's clock.
- `GET /v1/deals`: the caller's deals, and the deals that name the caller
  as paymaster or adjudicator.
- `PUT`, `GET` and `DELETE /v1/deals/{id}/content/{hash}`: content, at most
  1 MiB, checked against its hash on the way in. Whoever put it there can
  delete it; the entry that names its hash stays.

## Open questions

1. **The scope's name.** `record:write` is new, and people approve grants
   by scope, so the consent wording needs it.
2. **Who reads notes.** Above: the parties and the adjudicator, not the
   paymaster.
3. **Checking an old entry's signer without the issuer.** An entry's
   certificates name an issuer whose key is found through DNS. To check an
   entry years later the DNSSEC proof would have to be kept with it.
4. **Attestations** (settled, debt, ruled) lived on SBO beside deals. They
   can be derived from the record; where reputation is computed is not
   decided here.
5. **Rate limits** on opening deals, per person.
