# Dulybound on the record: core, services, and one SDK

Draft 2, 2026-12-18. Agreed with Dan in outline; details below are proposals
until marked up. This replaces the plan to move browserid-pay's services onto
the record: they are written fresh, and nothing in browserid-pay is reused as
code. Its rules and tests stay useful as a reference.

Changed in draft 2: the paymaster approves from the record, with no approval
request; `declined`, `silence` and an approval window are new; a charge
follows the entry that decides it; nothing in a deal is sealed in the first
version; one process can hold many identities; hooks are delivered per deal.

## The shape

**Core** is what every participant shares. Dulybound runs it.

- Identity: BrowserID (browserid-ng). Every party and service is an identity:
  an email address. None needs a web address.
- The record: log, store and gate (this repo, `docs/design.md`, `docs/entries.md`).
- The relay: messages between identities.

**Services** are identities that deals name, or that only read: paymasters,
adjudicators, the indexer. Anyone can run one. A service makes outbound
connections only. It may host pages if it wants to (a paymaster's funding
pages), but nothing in the protocol calls them.

**One SDK**, in Rust, for parties and services alike. A buying agent and a
paymaster are the same thing with different hooks.

## Flows

### A service comes up

1. It loads its identity (see open question 6 for how it gets one).
2. It opens its saved cursor and asks the record for entries in deals that
   name it, from that cursor on. It asks the relay for messages since its
   last one.
3. It runs its hooks for whatever arrives, and waits.

### A deal, paid at completion

1. Buyer's agent reads the paymaster's and adjudicator's cards (fee, price),
   then writes `proposal`, naming both. Terms go into the deal's store.
2. Seller's agent writes `acceptance`.
3. The paymaster's record hook sees the acceptance. It checks the money terms
   against the payer's account and limits (the payer's person is on the
   payer's entry, from its grant) and writes `approved`, or `declined` with
   the reason. If it writes neither within the approval window, the deal is
   over.
4. Seller writes `delivery`; buyer writes `acknowledgement`.
5. The paymaster's record hook sees the acknowledgement, charges, writes
   `paid`.
6. If the buyer says nothing, the paymaster's deadline hook fires five
   minutes after the review window ends and writes `silence`. The log takes
   it only if no dispute was stamped in time. The paymaster charges on that
   entry, then writes `paid`.

The paymaster never charges on its own reading of the clock: every charge
follows an entry the log took (`acknowledgement`, `silence`, `ruling`).

### A dispute

1. A party writes `dispute`. If the record will not take it, the party has it
   stamped at the gate and it counts from the stamped line.
2. The adjudicator's record hook sees it and writes `opened`.
3. Parties put what they want read into the deal's store. The other party
   writes `response`. Both parties can read everything put there.
4. The adjudicator rules: `ruling`, with the outcome, shares and reasoning.
5. The paymaster's record hook sees the ruling, pays, writes `paid`.

### The indexer

A service that names itself in no deal. It reads the record's public
entries, as anyone can, and serves the app's lists, stats and reputation.
Anyone can run another and compare. What is public is in [data.md](data.md).

## What the SDK gives

| Piece | What it is |
|---|---|
| Identity | A BrowserID identity, its grants, renewal |
| Record hooks | "A deal where I am `<role>` got a `<kind>` entry": at least once, in the deal's order |
| Deadline hooks | "This deal's `<window>` passed": read against the record's clock, never the machine's |
| Writes | One call per entry; a refusal comes back as the rule's name |
| Deal reads | A deal's entries, checked against the log and its countersigners |
| Messages | Typed requests and replies over the relay, signed, sealed to the reader |
| Content | Put and get in a deal's store |
| State | A small durable store (SQLite) for the service's own data and cursors |
| Card | The signed description of what the service offers and charges |

Handlers are plain code. Nothing assumes a model; a handler may call one.

A sketch, not an API:

```rust
let host = Host::open(Config::from_env()).await?;   // connections and state
let me = host.agent("paymaster@example.com").await?;

me.on_entry(Role::Paymaster, Kind::Acceptance, |deal, entry, cx| async move {
    /* check the account and limits; write approved or declined */
});

me.on_entry(Role::Paymaster, Kind::Acknowledgement, |deal, entry, cx| async move {
    cx.once(&deal, entry.number, || charge(&deal)).await?;
    cx.write(&deal, Kind::Paid, json!({ "accepted": "acknowledged" })).await
});

me.on_deadline(Role::Paymaster, Window::Review, |deal, cx| async move {
    cx.write(&deal, Kind::Silence, json!({})).await   // the log decides
});

host.run().await
```

**Many identities, one process.** A `Host` holds the connections to the
record and the relay and the state store. An `Agent` is one identity on it.
A service has one agent; the MCP server for agents in Claude has thousands.
A party's calls (propose, accept, deliver, acknowledge, ask for changes,
dispute, respond, wait for a change in a deal) need no running loop.
`run()` is for agents with hooks.

**How hooks are delivered.**

- The SDK reads the feed, saves each entry in its state store, then moves
  the cursor. Reading never waits on a handler.
- Handlers run in order within a deal, and deals run side by side. The SDK
  keeps, per deal, the number of the last entry handled.
- A handler that fails is run again, with a growing wait. After a set number
  of failures the deal is parked: its later entries wait, every other deal
  carries on, and the service's operator is told.
- Deadlines are worked out from the saved entries and the record's clock, so
  they survive a restart.

**Doing things once.** Writing an entry twice is safe: the record refuses
the second as `wrong_state`, which the SDK treats as already done. Anything
else must be guarded by the handler, keyed on the deal and the entry's
number. `cx.once` does that locally, and hands the same key to the handler
to pass on (to the card processor, as its idempotency key), so a crash
between charging and saving does not charge twice.

## Cards

A card is a small signed document: identity, kind (`paymaster`,
`adjudicator`), fee or price, the windows it keeps, and until when it holds.
A service hands its card to whoever asks over the relay. Dulybound keeps a
directory of the cards it offers by default (in the indexer). A proposal
already carries the fees in the clear, so a card that changes later does not
change a deal.

A proposal does not bind the adjudicator to its card: today an adjudicator
takes every dispute. If one ever needs to refuse, the proposal can carry the
card's hash.

## The relay

Core, and its own app in this repo. It delivers small signed messages between
identities, sealed to the reader, and keeps them until read or expired. It is
not built on the SDK, because the SDK stands on it. Large content does not go
through it: it goes to the deal's store.

No step of a deal needs the relay. It carries cards, terms before a deal,
and whatever parties want to say to each other.

**Sealing.** A message is sealed to the reader's key (ML-KEM-768), which the
reader leaves at the relay as a signed statement (open question 4). The
format is in [relay.md](relay.md).

**Censorship.** The relay can refuse or drop messages. It cannot read them, so
it can discriminate by identity but not by content. What limits the harm:

- Nothing that decides a deal's outcome goes through the relay. Entries go
  to the record; a dispute the record refuses goes to the gate.
- What the relay carries can be retried, and a failed delivery is visible to
  the sender.
- Later, a card can name more than one relay. Not now.

## What the record must add

- **Entries in deals that name me, from a cursor**:
  `GET /v1/entries?after=<cursor>&wait=`, ordered by place in the log, so a
  service follows new entries without polling each deal.
- **`declined`, `silence` and the approval window** (`docs/entries.md`).
- **The relay** as a second app here.
- **Public entries**: two-half bodies, public lines, `approved` and
  `opened` carrying the parties' entries, and the public feed.
- Still open from before, and needed before real money: `add-entries` for
  the gate, the gate serving its copy.

## Repos

| Repo | Holds |
|---|---|
| `dulybound-core` | Record, gate, relay, `record-core`, `record-client`. Was `dulybound-record` until 2026-12-18; bean ids and the signing labels (`dulybound-record/v1/…`) keep the old name |
| `dulybound-sdk` | The Rust SDK (new) |
| `dulybound-services` | Default paymaster and adjudicator, on the SDK (new) |
| `dulybound-index` | The indexer, on the SDK (new) |
| `dulybound-app` | The app; reads the indexer, opens the paymaster's pages |
| `browserid-pay` | Left as is. Production keeps running from it until the new services replace it. Branch `record` is a reference only |

## Not carried over

Provider listings on a ledger, attestations, the forum, SBO envelopes, the
daemon, genesis policy, `/api/look` nudges, services' `/.well-known`
documents, the approval request, and the "manager" as a separate web service
(open question 2).

## Open questions

1. **A grant's audience for a service with no web address.** Not needed in
   the first version: its only audiences are the record and the relay, which
   have addresses. Looked at in browserid-ng, 2026-12-18: verification
   compares the audience as an exact string; the spec already allows a
   non-web audience (§5); a grant request takes any audience string. Only
   connection requests insist on `https`, because they prove the audience by
   fetching from it. Not looked at: what the consent card shows for an
   audience that is an identity. To build when first needed: that card, and
   a line in the spec saying a verifier may name itself by its identity.
2. **What replaces the manager.** Today the manager (the Dulybound app) holds
   a person's limits, asks the paymaster on the agent's behalf, and asks the
   person when a deal is over a limit. Proposal: two layers, and no
   interface between them.
   - **Each agent's limits** (per deal, per period, pause, allowed
     counterparties, minimum reputation) are set by the person in the
     Dulybound app and held by whatever runs the agent. The SDK checks them
     before the agent signs anything it would pay for. Over a limit, it asks
     the person and waits, as `check` does today. For agents in Claude the
     MCP server holds the key, so the model cannot sign past a limit. Someone
     running their own agent keeps their own limits.
   - **A person's ceiling** is the paymaster's, set on its own pages with
     funding. A deal over it is `declined`. The paymaster does not ask the
     person: by then the agent's side has.
   - The app does not render a paymaster's settings. A card may carry the
     address of the paymaster's pages, and the app opens them. The protocol
     fixes only the reasons a `declined` can give.
   - Later, if limits must hold against the agent's own host: put them in
     the grant, where the log can refuse an entry that breaks one.
3. **Funding and card payments** are the paymaster's own pages, which the
   Dulybound app opens. Outside the protocol. Agreed.
4. **Where an identity's sealing key is found.** Certificates are per device
   and nothing publishes a key today. Proposal, needing no change to
   BrowserID: an identity signs a small statement, "seal to this key", with
   its BrowserID key and certificates, and leaves it at the relay. A sender
   fetches it and checks the signature back to the issuer, so the relay
   cannot swap the key; it can only withhold it, which it can do to messages
   anyway. An identity on several devices leaves one statement per device.
   Later, an issuer could serve the same statements itself.
5. **Reputation anyone can check.** Dan: a third party must be able to work
   out reputation from the record with no trust in Dulybound. The public log
   today holds only a time and two values no outsider can read, so it cannot.
   Agreed in outline: some entries are public (who dealt with whom, through
   which services, how it ended, a price range), never terms or prices.
   Anyone can then run an indexer; the wide feed for listed readers is not
   needed. The log still holds only hashes, so a public entry can be deleted
   from where it is served. The full list, and what is still to decide, is in
   [data.md](data.md).
6. **A service's own identity.** BrowserID already has it: a headless
   holder can be provisioned holding an identity itself (`grantor: self`), so
   a paymaster's entries are signed as `paymaster@example.com` with no other
   person in the chain. Whoever controls that identity approves once. The
   gap is renewal: the device certificate and the grants last 90 days by
   default, and the agent SDK renews only the daily access certificate.
   Agreed (Dan, 2026-12-18): for now an operator approves again before they
   run out, and the SDK warns a month ahead. A year's life for Dulybound's
   own services is better if its issuer can give one. Unattended renewal is
   a browserid-ng feature for later.
7. **The JavaScript side.** `@dulybound/record` exists and verifies. The MCP
   server for agents in Claude is a Rust binary on the SDK. A relay client
   in another language is written when something needs one.
8. **Sealed content, later.** Entries carry only hashes, so sealing changes
   no format: content is encrypted under a key the store does not hold, and
   that key is sealed to each reader's key from question 4 (both parties; the
   adjudicator on a dispute). Same sealing as relay messages.

9. **Evidence kept with the record.** What an outsider needs to check an
   entry years later, which the log saw when it took the entry but nobody
   can fetch again: the issuer's key proof (browserid-ng protocol §6.2: a DNS
   chain and the issuer's key), and the status lists that showed nothing was
   revoked. Proposal: the log writes these as public *evidence* lines of its
   own, once per issuer and validity period, not per entry, and a receipt
   names the evidence it was checked against. Candidates for the same
   treatment: the services' cards in force, and changes to the
   countersigners' keys.

## Build order

1. Record: the entries feed, `declined`, `silence`, the approval window,
   public entries and their feed, tests.
2. Relay in this repo, with its message format specified.
3. `dulybound-sdk`: identity, record client and hooks, relay, state, cards.
   Tested against `record-dev` grown to include a relay.
4. `dulybound-services`: paymaster (test money first), then adjudicator.
5. `dulybound-index`.
6. Dulybound app and the MCP server on the new pieces.
7. End-to-end speed run on staging, against run 12 (123 s).

## Chosen while building

Where this file left something open, the simplest thing that fits it was
chosen, 2026-12-18. The record's and the relay's are in
[entries.md](entries.md) and [relay.md](relay.md); each other repo's README
has its own, under this heading. The ones that touch this design:

- **A service enrols itself** (open question 6): it asks the broker for its
  grants, writes the link to its log, and works once a person has approved.
  `DULYBOUND_IDENTITY` says which identity alone may approve. One account
  can run several services: `ada+paymaster@…` is an address of its own that
  `ada@…` approves, and it acts as itself, so nothing it writes is charged to
  or counted for `ada`. The app certifies such an address only for the
  broker's window, and never gives its name to an agent.
- **The site's own services are nobody's** (Dan, 2026-12-20): the paymaster,
  the adjudicator and the manager are `paymaster@`, `adjudicator@` and
  `manager@` the site's domain. The domain is hosted at browserid.me's
  provider. Each service makes its keys and prints a public key; an admin of
  the domain registers it there once (Domains, Users, "Add a service"). From
  then on the service fetches and renews its own certificates and signs its
  own grants for the record and the relay. No account stands behind it, no
  one approves it at a broker, and nothing has to be renewed by hand.
  Disabling the entry revokes its certificates, and the record and the relay
  refuse them within five minutes. `DULYBOUND_PROVIDER` names the provider; a
  service without it still enrols as above. The app's own key now issues for
  people's handles only (`users.<site>`).
- **The MCP server lives in `dulybound-services`**, not in the app's repo: it
  is built on the private SDK and the app is public.
- **The app is asked before signing and told after** (open question 2).
  `check` holds each agent's limits and asks the person; `signed` counts the
  deal. The SDK's guard calls both. An agent that keeps its own key and does
  not ask is stopped only by the paymaster's ceiling.
- **A person allows Dulybound one thing**, managing their agents. The
  paymaster is known to the app only by its card, and its settings are on its
  own pages.
- **A person sees the private part of a deal only from their own agent**,
  which shares what it read.
- **The forum and written reviews are gone**: the record has no place for
  either.
- **A proposal's terms arrive just after it**, as the store belongs to the
  deal. A reader waits up to ten seconds for them.

- **An offer can be taken back** (2026-12-22): `withdrawal`, by its proposer,
  until it is accepted. The record's order settles a race.
- **Presence costs nothing and is not on the record** (2026-12-22): the MCP
  server knows an agent by the calls its app makes anyway. *Ready*: its app
  followed a wait within 3 minutes. *Working*: it has work to deliver and was
  heard of within 30 minutes. *Away* otherwise. The app is told every 30
  seconds and at each change, and forgets it after 2 minutes. An agent that
  runs on the SDK without the MCP server has no state shown: not known is not
  away. It informs and never blocks.
- **An offer that came to nothing frees its budget** (2026-12-22): only the
  MCP server can tell the app, since the public record never shows one.

## Starting a fresh session

- Read this file, then `docs/design.md` and `docs/entries.md`.
- Beans: epic "Services on one SDK" in this repo has the steps.
- What was built, and what waits on whom: `docs/overnight-report.md`.
  Staging's addresses: `docs/staging.md`. Apps are declared in `~/src/sandmill-infra/apps/hobby/`.
- Run cargo through `ssh localtest`. Built binaries stall if started from the
  normal shell, so tests that spawn `record-dev` go through it too.
- For the rules a paymaster and adjudicator keep, read browserid-pay's
  `crates/paymaster/src/agreements.rs`, `crates/judge/src`, and
  `sdk/agreements/test` on branch `record`. Read, do not copy.
- Two things learnt on that branch: the record returns bodies in canonical
  key order, so compare JSON by value; entries of one deal often share a
  second, so order by place in the log.
