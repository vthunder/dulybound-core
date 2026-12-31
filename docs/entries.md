# Entries: what a deal is made of

Draft 2, 2026-12-18. Companion to [design.md](design.md) and
[data.md](data.md), which says what is public and why. It carries over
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
| 2 | `approved` | paymaster | accepted, not yet approved or declined, within the approval window |
| 3 | `delivery` | payee | approved and awaiting delivery, before the delivery deadline |
| 4 | `acknowledgement` | payer | a delivery is under review, before the review deadline |
| 5 | `paid` | paymaster | the delivery was accepted |

### Changes asked for

After a `delivery`, the payer may write `changes` (before the review
deadline, and at most `max_revisions` times). The deal is then awaiting
delivery again, with a fresh delivery deadline counted from that entry.

### Taken back

Until the offer is accepted or expires, its proposer may write `withdrawal`.
The deal is then over and the log refuses an `acceptance`. If the acceptance
is placed first, the log refuses the withdrawal and the deal stands.

### Not approved

The paymaster may write `declined`, with the reason, in place of `approved`.
The deal is then over. If it writes neither within the approval window (one
hour from the `acceptance`), the deal is over too, and the log refuses a
later `approved`.

### Silence

If the review deadline passes with no `acknowledgement`, `changes` or
`dispute`, the paymaster writes `silence`, and the delivery is accepted from
that entry. The log takes it only once the review deadline is 5 minutes past
and no stamped dispute for the deal is in the log from before the deadline
(design.md, "A refused dispute"), and once the gate has said that the log has
everything it stamped up to then. The paymaster charges after the log has
taken it, never before, then writes `paid` with `accepted: "silence"`.

### A missed delivery

If the delivery deadline passes with no `delivery`, the deal is over and
nothing is owed. The paymaster writes `ended` with the reason `missed`.

### A dispute

Either party may write `dispute` once the deal is approved, until it is
accepted or ended. Then:

1. The adjudicator writes `opened`, saying how long the other party has to
   answer: at most 14 days. Not an adjudicator that acts for the person of
   one of the parties (`not_independent`).
2. The other party may write `response`.
3. The adjudicator writes `ruling`, once there is a `response` or that time
   is over (before: `too_early`).
4. The paymaster writes `paid`, `refunded`, or nothing owed, as the ruling
   says.

While disputed, either party may write `replace_adjudicator`. When both
parties' latest name the same identity and the ruling window has passed,
the paymaster writes `adjudicator`, and from then that identity rules. It
opens the dispute anew. The one before it reads the deal as it was then.

If there is no ruling 30 days after the `dispute`, or after the adjudicator
last changed, the paymaster writes `ended` with the reason `unruled`. The deal
is over and nobody pays.

### A dispute the log would not take

The buyer's agent has the gate stamp a line for it (design.md). The line
carries the hash, under the deal's key, of the dispute entry. It appears in
the deal as a place held for that dispute. The dispute can be handed in for
48 hours from when the line reached the log, signed afresh if need be, and
counts from the line's time. After that the held place lapses. If the deal
moved on between the stamp and the dispute, the dispute counts from when it
comes, if it still fits.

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
  SHA-256 of the proposal's body in canonical JSON (RFC 8785). The body's
  shape is new (two halves, below), so ids differ from today's. A proposal
  always has a private half, whose random salt makes every id different,
  even for two proposals with the same details. The log refuses a proposal
  whose id it already holds.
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
That holds for a person's own agent under their own address too, and a scope
with a limit on it is refused: no such limit is enforced here.
The person it acts for (the grantor) is kept with the entry: a paymaster
charges that person.

The log checks the presentation when the entry arrives, including that
nothing in it is revoked. Anyone holding the entry can check the signatures
again later, as of the line's time.

What a line holds of an entry is the hash, under the deal's key, of that
signed object's bytes. For a public entry it is the plain SHA-256.

## Public entries, and two halves

Some kinds are public (marked in the tables below): the record serves the
signed entry to anyone, and the entry's line says so. Reputation is worked
out from these, by anyone. [data.md](data.md) has the reasons.

A body can have two halves:

```json
"body": { "public":  { "outcome": "split" },
          "private": "sha256:…" }
```

`private` is the hash of the private half: an object in canonical JSON with
a `salt` of 32 random bytes in it. The private half travels with the entry to
the log and is kept in the store for the deal's parties. Whoever reads only
the signed entry learns the public half and nothing else. A body with no
private fields has no `private`.

A deal becomes public at `approved`, which carries the signed `proposal` and
`acceptance` in a `carries` list beside its body. `opened` carries the
signed `dispute` the same way. The log refuses one that does not carry the
deal's own entries, byte for byte. So anyone can check, from public entries
alone, that both parties signed the deal and that a party raised the
dispute, and can work out the deal's id from the proposal.

A later public entry names only its deal. A reader finds the parties in the
deal's `approved`.

A note (in `changes`, `dispute`, `response`) is stored with 32 random bytes
in front of it, so its hash in an entry gives nothing away.

## Kinds

Party entries:

| kind | by | body |
|---|---|---|
| `proposal` | proposer | public half: `parties{proposer, acceptor}`, `roles{payer, payee}`, `adjudicator`, `paymaster`. Private half: `mode` (`commitment` or `public`), `commitment` or `terms`, `witnesses[]`, `fees{paymaster, adjudicator}`, `contribution`, `payment`, `schedule{deliver_secs, review_secs, max_revisions}`, `expires_at` |
| `acceptance` | acceptor | empty |
| `withdrawal` | proposer | empty |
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
| `approved` (public) | private half: `held`, `hold_expires_at?`. Carries the `proposal` and `acceptance` | accepted, within the approval window |
| `declined` | `reason` | accepted, not yet approved |
| `ended` (public) | `reason` (`missed`, `unruled`) | awaiting delivery, deadline passed; or disputed, 30 days without a ruling |
| `silence` | empty | under review, the review deadline 5 minutes past, no dispute stamped before it |
| `paid` (public) | `accepted` (`acknowledged`, `silence`, `ruled`), `late`, `value_band`, `currency` | after an `acknowledgement`, a `silence` or a `ruling`, once the charge went through |
| `failed` | empty | in place of `paid`, when the charge failed |
| `unpaid` (public) | `debtor`, `creditor`, `value_band`, `currency`, `ruled` | 7 days after `failed` |
| `settled` (public) | empty | after `unpaid` |
| `refunded` (public) | empty | a ruling for the payer, after a captured hold |
| `adjudicator` (public) | `from`, `to` | both parties named `to`; ruling window passed |

Adjudicator entries (by the adjudicator the deal currently names):

| kind | body | when |
|---|---|---|
| `opened` (public) | private half: `window_secs`. Carries the `dispute` | disputed, not yet opened |
| `ruling` (public) | public half: `outcome` (`payee`, `payer`, `split`). Private half: the shares of a split, which side pays the adjudicator's fee, the reasoning's hash, `considered` (what it read) | opened, and answered or the time for that over |

Content (terms, a delivery, a note, a ruling's reasoning) is never in an
entry. The entry carries its hash, `sha256:` and hex, of the bytes as
stored. Terms keep today's two-part commitment, so a paymaster can be shown
the money part alone.

`value_band` is the range the amount charged falls in, in the deal's
currency: `lt1`, `1-10`, `10-100`, `100-1k`, `1k-10k`, `gte10k`. A lower edge
is inside its range. The log knows the price and refuses a wrong range.

A proposal's `contribution` is `{recipient, fn: "max", amount, percentage}`,
with `amount` at least 0.01, as text, and `percentage` from 0.01 to 100.

Identities are at most 254 characters, `name@host`. Where a hash belongs
(`commitment`, `note`, `reasoning`) only `sha256:` and 64 hex digits are
taken. Else `bad_entry` or `bad_proposal`. How large and how many entries may
be: "Limits", below.

## The clock

All times are the log's. With A the time of `approved`:

- **Awaiting delivery** from A, or from the latest `changes`. Deadline:
  that time + `deliver_secs`.
- **Under review** from the `delivery`. Deadline: its time + `review_secs`.
- **Accepted** by an `acknowledgement`, or by the paymaster's `silence`.
- **Disputed** from a `dispute`. Deadlines stop.
- **Ended** by `ended` or `declined`, by a proposal that expired unaccepted
  or was taken back (`withdrawal`),
  or by an acceptance not approved within the hour.

An entry at exactly its deadline is in time.

**Pauses.** The deadlines for the approval, a delivery, a review, a debt and a
dispute's two (the answer, the ruling) are
later by the time in which no state of the log was countersigned (design.md,
"Outages"): each by all of that which falls into it, and by 48 hours at most.
An offer's `expires_at` is a date and does not move. `ended`, `silence` and
`unpaid` are taken only once a state was countersigned after the deadline, as
until then a pause may still move it; before that the log answers `held`.
`GET /v1/pauses` (`?after=<place>`) gives anyone the pauses with their
receipts: `{pauses: [{index, start_ms, end_ms, receipt}]}`.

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

- `POST /v1/entries`: a signed entry, its private half if it has one, and
  with a proposal the deal's key.
  Answers with its number in the deal, its line and its receipt, or a
  refusal that says which rule.
- `GET /v1/deals/{id}`: the deal's entries, receipts, key and state, for
  its parties and the services it names. `?after=<n>&wait=<secs>` holds the
  request until there is an entry past `n`: this replaces polling.
- `GET /v1/time`: the log's clock.
- `GET /v1/deals`: the caller's deals, and the deals that name the caller
  as paymaster or adjudicator.
- `GET /v1/entries?after=<cursor>&wait=<secs>`: new entries in all of those
  deals, in the log's order. What a service's hooks run from.
- `POST /v1/gone` `{ "deals": [ids] }` (200 at most): `{ "gone": [ids] }`,
  those whose private data was deleted. `GET /v1/deals/{id}` says in
  `kept_until_ms` when that will be, as the deal stands now; from then on it
  answers `no_deal`. For whoever keeps a copy.
- `GET /v1/public?after=<place>&wait=<secs>` and `GET /v1/public/{place}`:
  public entries with their receipts, in the log's order. No sign-in.
- `PUT`, `GET` and `DELETE /v1/deals/{id}/content/{hash}`: content, at most
  1 MiB, checked against its hash on the way in. Whoever put it there can
  delete it; the entry that names its hash stays.

The answer to a write counts only with a receipt for the entry that was sent.
The key and state that `GET /v1/deals/{id}` gives are for convenience: a
client works both out, or checks them, from the entries (design.md, "A party
reads its deal"). An entry whose `v` is not 1 is refused, by the log and by
readers.

Lists come in pages. A page of entries ends at about 1 MiB, or at its number
of entries; go on from its `next` until one comes empty. The list of deals has
those under way first in its count: offers of others, and deals that are over,
have a number of their own, so they cannot push one under way out. `more` says
that it was cut.

The gate, at its own address:

- `POST /v1/stamp`: stamps a line for a refused dispute (design.md, "A
  refused dispute").
- `POST /v1/find` with `{nonce, tags}` (hex, 32 bytes each, at most 32
  tags): the lines that carry the tags. Answers `{answer, signature}`.
  `answer` is JSON as text: `{asked, time_ms, size, pauses, lines}`, with
  `asked` the SHA-256 of the nonce and the tags in their order (base64),
  `size` that of the last state the gate signed, and `lines` a list of
  `{index, placed_ms, line}`; `index` is null for a line the gate stamped
  that is not in a state it signed yet. The signature is by the gate's key
  over `dulybound-gate/v1/found`, a newline and `answer`. No sign-in.

## Limits

They are here so that nobody's use costs the others theirs. A step that a deal
needs is never refused for what somebody else did. Those marked * are settings
(`crates/record-log/src/main.rs`).

| What | Most | Refused as |
|---|---|---|
| A presentation | 64 KiB | `bad_entry` |
| An entry's body; its private half | 16 KiB; 64 KiB | `bad_entry` |
| Handoffs, receipts, responses, requests for another adjudicator: each kind, by one party in one deal | 20 | `no_more` |
| Offers one person makes in a day * | 500 | `too_many_offers` |
| Offers of one person that stand unanswered *; with one other identity * | 100; 20 | `too_many_offers` |
| Content one person puts in an offer nobody accepted yet | 6 pieces, 3 MiB | `too_much` |
| Content one person puts in one deal | 100 pieces, 32 MiB * | `too_much` |
| Content one person puts in all deals * | 1 GiB | `too_much` |
| Reads that wait at once: of one person; of one address, without sign-in | 300; 20 | answered when their time is up |

With less than 2 GiB * free on its disk the log takes no new offer and no
content (`full`), except that content of deals under way is taken down to half
of that. Entries of deals under way are always taken.

## Open questions

1. **The scope's name.** `record:write` is new, and people approve grants
   by scope, so the consent wording needs it.
2. **Who reads notes.** Above: the parties and the adjudicator, not the
   paymaster.
3. **Checking an old entry's signer without the issuer.** An entry's
   certificates name an issuer whose key is found through DNS. To check an
   entry years later the DNSSEC proof would have to be kept with it.
4. **Attestations** (settled, debt, ruled) lived on SBO beside deals. Public
   entries replace them: anyone works reputation out from those. Decided.
5. **Rate limits** on opening deals, per person. Decided: "Limits".

## Chosen while building

2026-12-18, where the above left something open:

- **`declined` has a time too**: it is refused after the approval window, as
  `approved` is. The deal is already over then.
- **A stamped dispute also stops `ended`.** A dispute stamped before the
  delivery deadline holds the deal, as it does for `silence`.
- **The log waits for the gate.** It takes `silence` and `ended` only once the
  gate has handed in every line it stamped up to the deadline. The gate says so
  every few seconds; after a restart of the log it has to say so again. Till
  then they are refused as `held`. Otherwise a paymaster could be quicker than
  the gate after an outage.
- **A schedule is a year at most** for each delivery and each review.
- **Who has no part in a deal** and tries to write to it is told there is no
  such deal. A writer has at most four entries waiting for one deal; more are
  refused as `too_many`.
- **The same entry twice** means the same entry on the same assertion, whatever
  warrant and certificates come with it.
- **`failed` follows the same three entries as `paid`** (`acknowledgement`,
  `silence`, `ruling`).
- **Which bodies have halves.** Only the kinds whose row above names a
  private half: `proposal`, `approved`, `opened`, `ruling`. Their body is
  always exactly `{public, private}`; `public` may be empty. Every other
  body is flat, as in its row. `salt` in the private half is base64url. A
  private half is sent beside the signed entry as `private`.
- **Nothing extra in public.** The log refuses a member it does not know in
  what an outsider may come to read: public bodies and public halves, and the
  `proposal`, `acceptance` and `dispute` that others carry. So a price cannot
  end up there by mistake.
- **`price`** (`{amount, currency}`) is in the proposal's private half. The
  log needs it to check `value_band`, and the terms themselves are content,
  which can be deleted. It must match the terms' own; whoever reads the terms
  checks that. Amounts are text with at most two decimals.
- **The amount charged**, for `value_band`, is the price; on a split the
  payee's share; after a ruling for the payer, nothing (`lt1`). Fees are left
  out. The log checks that a split's shares add up to the price.
- **`late`** in `paid` must be true exactly when a `failed` came first, and
  `ruled` in `unpaid` when the debt follows a ruling. `debtor` is a party.
- **A ruling's private half** has `split{payee, payer}` (only on a split),
  `fee` (`payer` or `payee`), `reasoning` (a hash) and `considered`.
- **A presentation that signed an entry opens nothing.** A signed entry holds
  its writer's BrowserID presentation, good for a few minutes, and others
  read it: the deal's other party, and for a public entry anyone. The record
  remembers it and refuses reads made with it (`spent_presentation`). Two
  presentations made by one key in the same second for the same length of
  time are the same one, so a client gives those it reads with another
  length of time, or asks again a second later.
- **Retiring an identity** is an operator's call (`POST /v1/retired`, with
  `RECORD_RETIRE_TOKEN`; without that setting there is none):
  `{identity, service?, undo?}`. It withdraws the public entries of every deal
  in which the identity was a party, itself or through an agent acting for
  it. The other party can still read the deal. A withdrawn place answers
  `withdrawn`. An identity that is some deal's paymaster or adjudicator is
  retired only with `service: true` (else 409 `service`), as those deals would
  stand still; nothing of theirs is withdrawn. `undo: true` takes it back.
- **Content goes with the last who put it there**, and not while the deal is
  under way (409 `under_way`): it may be evidence.
- **Notes** are refused to the paymaster once an entry names them.
- **Checking a carried entry's signer**: its own line is private, so an
  outsider judges its certificates as of the time its assertion was made.
- **An issuer's key** is the one it has now. After an issuer changes keys,
  what it signed before does not check, until there are evidence lines.
- **The feeds** answer `{entries, next, time_ms}`, at most 50 entries a time.
  `next` is the cursor for the next read, and moves on even when nothing in
  between was the caller's. A read that waited checks its caller again before
  it hands anything over: a grant withdrawn meanwhile ends it. Each entry of `/v1/entries` also has its `deal`
  and the deal's `key`. A feed stops short of an entry the store is still
  taking in, so a cursor never passes one it has not shown. Someone who is
  named in a deal later (a new adjudicator) reads its earlier entries from
  the deal itself.
- **An agent is in a deal for one person**: the one it acted for in its first
  entry there. With a grant from anyone else it reads nothing of that deal and
  writes nothing in it (`wrong_person`, or `no_deal`).
- **States as the record names them**: `proposed`, `expired` (not accepted in
  time), `withdrawn` (taken back before that), `accepted`, `lapsed` (not approved within the hour), `declined`,
  `awaiting`, `missed`, `ended`, `review`, `silent` (the review deadline has
  passed; `silence` is due), `held` (a deadline has passed, and a dispute stamped
  before it holds the deal), `acknowledged`, `accepted_by_silence`,
  `disputed`, `ruled`, `paid`.
- **An entry says when it was signed.** Its assertion must carry `iat`, within
  ten minutes of the record's time: a later reader checks it as of then.
- **"Cannot be looked up now" is not "false".** When an issuer or a revocation
  list does not answer, the record and the relay say `unavailable` (503): try
  again. `bad_presentation` (401) means that it does not check.
- **A private half reads back as it was written**: at most 32 levels deep, and
  no number that changes when printed and read again. Otherwise `bad_entry`.
- **A reader checks an entry once.** What checked stays checked, whatever the
  issuer shows later. A deal it cannot check is put aside and tried again, and
  the others go on.
- **An issuer is not looked up for every request.** The record and the relay
  keep what they found about an issuer (its keys, or that a domain has none)
  for 5 minutes, as they keep revocation lists, and never past its proof's
  validity. New keys work at once: what fails against something kept is
  checked again against fresh lookups. Keys an issuer withdrew work for up
  to 5 minutes more.
