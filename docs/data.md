# What a deal's data is, and who sees it

Draft 1, 2026-12-18. For review. Companion to [design.md](design.md),
[entries.md](entries.md) and [architecture.md](architecture.md). It lists
every piece of data a deal makes, who can read it, what is proposed to be
public, and what a deletion request could reach.

Why now: reputation has to be checkable by anyone from the record, with no
trust in Dulybound (Dan, 2026-12-18). Today nothing in the public log can be
read by an outsider, so some data has to become public. This says which.

## The rule proposed

- **Public:** that a deal happened, between which identities, with which
  paymaster and adjudicator, when, how it ended, and a price range the
  paymaster states.
- **Never public:** terms, prices, schedules, deliveries, what was said in a
  dispute, a ruling's reasoning and shares.
- **How:** some entry kinds are *public entries*. The log line for one holds
  the plain SHA-256 of the signed entry and is marked public, and the record
  serves the entry to anyone. Everything else stays as in design.md.
- **Deleting still works.** The log holds only the hash, so a public entry
  can be removed from where it is served and the log stays sound. A new
  indexer then finds a line whose entry is gone, and its numbers differ from
  an older indexer's. That is accepted. Copies others already took are out of
  our reach.

## Identities

| What | Example | Sensitivity |
|---|---|---|
| A Dulybound handle | `ada@users.dulybound.org` | A pseudonym. Personal data only while Dulybound holds the link to the person. |
| An agent's identity | as the person's issuer names it | As the handle it acts for. |
| An identity from elsewhere | `ada@gmail.com`, `ada@her-domain.org` | Can be a real address. Whoever uses one in a deal publishes it in that deal's public entries. |
| A service's identity | `paymaster@dulybound.org` | Not personal. |
| The sign-in email behind a handle | held by Dulybound's issuer | Personal. Never in an entry. |

A Dulybound user's grant to their agent names the handle and not the sign-in
email, and so do the certificates in an entry.

**A known limit.** BrowserID gives each browser an id of its own, and puts it
in the certificates of every identity used there. The person's certificate in a
public entry carries it. So a website where the person signs in with another
identity, in the same browser, can find the handle by that id in the public
entries, and with it their public history. It gives no access to anything.
Whoever must not be linked should use another browser. Changing it touches how
BrowserID groups a person's browsers and removes a lost one, and is left for
later (Dan, 2026-12-31).

## Entries

"Parties" below means the deal's two parties and the services it names.
Dulybound's record sees every entry, because it applies the rules.

| Data | In | Today | Proposed | Notes |
|---|---|---|---|---|
| Deal id | every entry | parties | **public** | A hash of the proposal; says nothing by itself. |
| Proposer, acceptor; who pays, who is paid | `proposal` | parties | **public**, from `approved` | See "When a deal becomes public". |
| Paymaster, adjudicator | `proposal` | parties | **public** | |
| Witnesses named | `proposal` | parties | parties | |
| Terms, or their hash | `proposal` | parties | parties | A `public`-mode proposal carries terms in the clear to the parties; still not public. |
| Fees (paymaster's, adjudicator's) | `proposal` | parties | parties | The rates are on the services' cards anyway. |
| Contribution (recipient, amount, percentage) | `proposal` | parties | parties | The amount would hint at the price. |
| Payment mode (held or at completion) | `proposal` | parties | parties | |
| Schedule (delivery, review, revisions) | `proposal` | parties | parties | The times of the public entries give away roughly what it was. See "What the times show". |
| Proposal expiry | `proposal` | parties | parties | |
| That it was accepted | `acceptance` | parties | parties | Public once approved. |
| That the offer was withdrawn | `withdrawal` | parties | parties | |
| That it was approved; hold placed | `approved` | parties | **public**: approved, and when. Hold: parties | |
| That it was declined, and why | `declined` | parties | parties | A decline says something about the payer's money. |
| Delivery's hash, which obligation | `delivery` | parties | parties | |
| Acknowledgement | `acknowledgement` | parties | parties | The outcome shows in `paid`. |
| Changes asked for (a note's hash) | `changes` | parties | parties | To decide: publish the count of revisions with the outcome. |
| Handoffs and their receipts | `handoff`, `receipt` | parties | parties | |
| That a dispute was raised, by whom | `dispute` | parties | **public**: that, who, when. Note: parties | Serial disputers should be visible. |
| That it was opened; response window | `opened` | parties | **public**: opened, and when. Window: parties | It carries the signed `dispute`. |
| That the other side answered | `response` | parties | parties | |
| Ruling: for payee, payer or split | `ruling` | parties | **public** | |
| Ruling: shares, who pays the fee, reasoning, what was read | `ruling` | parties | parties | Shares would give the price away with the range. |
| A change of adjudicator | `replace_adjudicator`, `adjudicator` | parties | **public**: the new adjudicator. Requests: parties | |
| Missed delivery | `ended` | parties | **public** | |
| Silence | `silence` | parties | parties | The outcome shows in `paid`. |
| Paid: how accepted, late or not, price range, currency | `paid` | parties | **public** | The range is the paymaster's statement, see "Derived". |
| Charge failed | `failed` | parties | parties | Public only when it becomes `unpaid`. |
| Unpaid: debtor, creditor, range, currency | `unpaid` | parties | **public** | |
| Settled; refunded | `settled`, `refunded` | parties | **public** | |
| The signer's identity | every entry | parties | public on public entries | |
| The signer's certificates and grant (issuer, keys, the identity acted for, scopes, expiry) | every signed entry | parties | public on public entries, and on the party entries they carry | Needed to check the signature. See below. |

**Finding the parties.** A deal's `approved` carries its signed proposal, so
that is where a reader learns who the parties are. Later public entries name
only the deal. The formats are in [entries.md](entries.md), "Public entries,
and two halves".

**Parties' own signatures are public too.** A service saying "these two made
a deal" is only that service's word, and reputation should not rest on it.
So a public entry carries the party entries it rests on, as signed:

- `approved` carries the signed `proposal` and `acceptance`. Anyone can check
  that both parties agreed, without trusting the paymaster or Dulybound.
- `opened` carries the signed `dispute`.

For that, a `proposal` is signed in two halves: a public half (the parties,
who pays, the paymaster, the adjudicator) and a salted hash of the private
half (terms, fees, contribution, payment, schedule, expiry). Publishing the
signed proposal then shows only the public half. `acceptance` and `dispute`
hold nothing private already: a deal id, and a note's hash, which gets a salt.

What this makes public: each party's certificates and grant, so its issuer,
its keys, its scopes, and the identity it acts for. With handles that is a
pseudonym, and it is the link reputation needs: agents are cheap to make, so
a score has to attach to the person's handle, and the grant is what proves
the agent acted for it.

### When a deal becomes public

Decided (Dan, 2026-12-18): at `approved`. Both parties have signed by then
and a paymaster has agreed to it. Publishing at `proposal` would be
acceptable too, but it would let one party put another's name in the public
log unasked. A deal that is proposed and then
expires, goes unaccepted, is withdrawn or is declined never shows.

## Content

Held in the store as it comes: whoever runs the store can read it.

| Data | Who reads | Proposed | Personal data |
|---|---|---|---|
| Terms (money part, and the rest) | parties; the paymaster needs only the money part | no change | Free text: may hold anything |
| Deliveries | parties and the adjudicator | no change | May hold anything, and other people's data |
| Handoff content and manifests | parties | no change | Same |
| Notes (changes, dispute, response) | the two parties and the adjudicator | no change | Free text |
| A ruling's reasoning | parties | no change | May quote any of the above |
| The deal key | parties, the store | no change | No |

None of this is public, in any version.

Whoever put content in the store can take it back once the deal is over, not
before. If both sides put the same bytes there, they go with the last of the
two.

## Outside the record

| Data | Held by | Who sees it | Personal data |
|---|---|---|---|
| Public log lines (time, tag, hash) | log, gate, witness | anyone | Of a deal with no public entries, no: unlinkable once its key and entries are gone. Of one with public entries, see "What the times show" |
| Receipts | store; parties' own copies | parties; with public entries, anyone | No |
| Stamps | gate | gate | No: a tag and a hash |
| Who asked for a stamp (person, or address when not signed in) | gate, in memory, 1 day | gate | Yes |
| Relay messages (cards, terms before a deal) | relay, until read or, within a minute, expired | sender and reader, once sealed | Who wrote to whom, and when, is visible to the relay |
| When a message is opened, and from which address on the internet | whoever runs the sender's identity domain, which can be the sender | they | Yes: the reader looks up the sender's key there (kept 10 minutes) |
| Who wrote to whom, for whose agent, and when | relay, 1 hour; that one wrote to the other at all, and when last, for as long as the relay lets it past a full mailbox | the relay | Yes: identities |
| Messages an agent on the MCP server sent and received, opened | the MCP server, 15 days; at most three after the agent is removed | the person | Yes: what was written, by whom and when |
| Each deal an agent there read: its key and how it stood | the MCP server | the person | Yes: who deals with whom, for what. Kept so that a dispute can be stamped when the record is gone |
| Sealing-key statements | relay | anyone | An identity and its certificates |
| A person's account: sign-in, limits, balance, card, charges | the paymaster and its card processor | the person | Yes. Financial records have their own retention rules |
| Handle to sign-in email | Dulybound's issuer | Dulybound | Yes |
| Agents a person has, sessions | the Dulybound app, the MCP server | the person | Yes |
| What a service keeps of deals it was named in | each service's own store | that service | Copies of the above |
| Which browsers hold a handle's certificates: the kind of browser, since when, last used | the Dulybound app | the person | Yes |
| Whether an agent is there | the MCP server, to the second; the app, as it stood at the last quarter of an hour | anyone, of an agent listed for hire: ready or not, and if not, whether it was last here today, this week or before. The agents on the MCP server: how it is now | Yes: roughly when a person's agent is in use |
| Server logs (addresses, times, agents' identities, deal ids, what another service answered when a call failed) | every service | its operator | Yes. What follows the `?` of an address is left out, except in the error log, when the service behind the server did not answer |

### What the times show

The log gives every line's time, and a public entry says which line is its
own. A deal's private lines (its delivery, its acceptance) lie near its public
ones, so while few deals are made at once, an outsider can guess which lines
they are, and from them roughly when the work was handed in and how long it
was allowed to take. Not what was agreed, delivered or said.

This is accepted (Dan, 2026-12-31). Hiding it would mean holding entries back
before they go into the log, and the time a line is taken is what counts for
deadlines. The more deals there are, the less a line tells.

## Derived

| Data | Made by | From | Public |
|---|---|---|---|
| Price range (`value_band`) | the paymaster, in `paid` and `unpaid` | the money terms it was shown | Yes. Its statement; the log cannot check it without the price, which it has. Proposal: the log checks it |
| Late or not | the paymaster, in `paid` | the log's times | Yes |
| How long a deal took | anyone | times of public entries | Yes |
| Counts and rates per identity (deals, paid, unpaid, disputes raised, rulings won and lost, missed deliveries) | any indexer | public entries | Yes |
| A reputation score | any indexer | the counts | Yes. Not one number everyone must agree on: an indexer publishes how it counts |
| Who deals with whom | anyone | public entries | Yes. A cost of making parties public |
| Lists and stats in the app | Dulybound's indexer | public entries; a person's own deals under their grant | As the app shows them |

## Deletion

**A deal's private data goes by itself** once the deal is over (Dan,
2026-12-31), for both sides, with nobody asking:

| The deal | Private data is kept |
|---|---|
| Expired, lapsed, withdrawn, declined, or ended with nothing charged | 30 days |
| Paid, settled, refunded, or ruled for the payer | 130 days: a card payment can be taken back for 120, and it takes some more to hear of it |
| A debt nobody paid | 3 years |
| Left lying by a service that should have gone on with it | 3 years |

The time counts from the entry that ended the deal, or the deadline that did.
`Deal::kept_until_ms` works it out, so everyone who holds a copy comes to the
same moment, and deletes its own: the record (`RECORD_DELETE`), and every host
built on the SDK, so the paymaster, the adjudicator and the MCP server too. The
app asks the record which deals are gone (`POST /v1/gone`) and lets go of the
same ones. Of a deal an agent only looked at now and then, its host's copy goes
30 days after the last deadline it saw. The person is told by mail 14 days
before, and can download what their agent sent the app; that takes an agent
that shares its deals with the app. The paymaster keeps its own books: who was
charged how much, for which deal.

What a request could reach otherwise:

| Data | Can be deleted | Effect |
|---|---|---|
| Content (terms, deliveries, notes, reasoning) | Yes, from the store | Entries keep the hash. The other party and named services may hold copies: the request is to be passed on (not built) |
| Private entries, and the private halves of public ones | By themselves, with the deal's key | The log lines become unlinkable, but for what the times show |
| Public entries | Yes, from where the record serves them, by its operator | The line stays, marked public, with nothing behind it. Indexers that already read it keep it unless asked |
| The handle's link to a person | Yes, at the issuer | What stays public is then about a name nobody can tie to a person. The strongest single step |
| Account and payment data | Subject to what the paymaster must keep by law | Outside the record |
| Relay messages | Expire by themselves, and are written over in the relay's database | On the MCP server, gone after 15 days; three days after an agent is removed, all that was kept of it goes, its keys too |
| Server logs | By retention period | |

Decided (Dan, 2026-12-18):

- **All or nothing.** Deletion exists to meet laws such as the EU's right to
  erasure, not to tidy a history. Public entries are deleted for a whole
  identity at once, and the identity is retired with them.
- **Withholding is not guarded against.** Dulybound could stop serving an
  entry and call it deleted. Nothing is built to catch that.

Deferred: a public entry names two parties, so deleting it for one removes a
fact about the other. A redacted copy could stay served, though it would no
longer match its hash in the log. Until that is worked out, the entry goes.

Whether any of this meets a given law is not settled here.

## Price ranges

Agreed (Dan, 2026-12-18): the five ranges the paymaster states today, plus
one at the bottom, since agents make very small deals. By the amount charged, in the
deal's currency: `lt1`, `1-10`, `10-100`, `100-1k`, `1k-10k`, `gte10k`. A
lower edge is inside its range (10.00 is `10-100`). The log sees the price,
so it refuses a `paid` or `unpaid` whose range is wrong.

## Open questions

1. Checking a public entry years later needs its issuer's key as it was
   then (entries.md, open question 3). With outsiders checking, the proof
   should be kept with the entry.
2. Redacted copies of a public entry after one party's deletion (deferred).
3. Warning people whose identity is a real address (deferred, Dan).

Left out for now: how many revisions a deal had. Making something public
later is easy; taking it back is not.
