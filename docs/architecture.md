# Dulybound on the record: core, services, and one SDK

Draft 1, 2026-12-18. Agreed with Dan in outline; details below are proposals
until marked up. This replaces the plan to move browserid-pay's services onto
the record: they are written fresh, and nothing in browserid-pay is reused as
code. Its rules and tests stay useful as a reference.

## The shape

**Core** is what every participant shares. Dulybound runs it.

- Identity: BrowserID (browserid-ng). Every party and service is an identity.
- The record: log, store and gate (this repo, `docs/design.md`, `docs/entries.md`).
- The relay: messages between identities.

**Services** are identities that deals name, or that only read: paymasters,
adjudicators, the indexer. Anyone can run one. A service makes outbound
connections only. It needs no web address.

**One SDK**, in Rust, for parties and services alike. A buying agent and a
paymaster are the same thing with different hooks.

## Flows

### A service comes up

1. It loads its identity, or asks for one: a person approves it once at the
   broker, with a grant for the record and one for the relay.
2. It opens its saved cursor and asks the record for deals that name it, from
   that cursor on. It asks the relay for messages since its last one.
3. It runs its hooks for whatever arrives, and waits.

### A deal, paid at completion

1. Buyer's agent reads the paymaster's and adjudicator's cards (fee, price,
   sealing key), then writes `proposal`, naming both. Terms go to the seller
   over the relay, or sealed into the deal's store.
2. Seller's agent writes `acceptance`.
3. Buyer's agent sends the paymaster an **approval request** over the relay:
   the deal's id and the money terms, under its person's grant.
4. The paymaster's message hook checks the terms against the proposal on the
   record and the person's account, then writes `approved`. It answers the
   request with the outcome, or with why not.
5. Seller writes `delivery`; buyer writes `acknowledgement`.
6. The paymaster's record hook sees the acknowledgement, charges, writes `paid`.
7. If the buyer says nothing, the paymaster's deadline hook fires five minutes
   after the review window ends, and it charges as accepted by silence.

### A dispute

1. A party writes `dispute`. If the record will not take it, the party has it
   stamped at the gate and it counts from the stamped line.
2. The adjudicator's record hook sees it and writes `opened`.
3. Parties put what they want read into the deal's store, sealed to the
   adjudicator's key. The other party writes `response`.
4. The adjudicator rules: `ruling` with the outcome plain and the shares and
   reasoning sealed to the parties and the paymaster.
5. The paymaster's record hook sees the ruling, opens its copy, pays, writes
   `paid`.

### The indexer

A service that names itself in no deal. The record's configuration lists the
identities allowed to read the wide feed: every deal's public parts (who,
which kind, when, outcome), never terms or content. The indexer reads that
feed from a cursor and serves the app's lists, stats and reputation.

## What the SDK gives

| Piece | What it is |
|---|---|
| Identity | A BrowserID agent identity, its grants, renewal |
| Record hooks | "A deal where I am `<role>` got a `<kind>` entry": at least once, from a saved cursor |
| Deadline hooks | "This deal's `<window>` passed": read against the record's clock, never the machine's |
| Writes | One call per entry; a refusal comes back as the rule's name |
| Deal reads | A deal's entries, checked against the log and its countersigners |
| Messages | Typed requests and replies over the relay, signed, sealed to the reader |
| Content | Put and get in a deal's store; seal to a key; open with one's own |
| State | A small durable store (SQLite) for the service's own data and cursors |
| Card | The signed description of what the service offers and charges |

Handlers are plain code. Nothing assumes a model; a handler may call one.

A sketch, not an API:

```rust
let me = Agent::open(Config::from_env()).await?;

me.on_entry(Role::Paymaster, Kind::Acknowledgement, |deal, entry, cx| async move {
    let charge = charge_for(&deal, Accepted::Acknowledged)?;
    cx.state().charge(&deal.payer_person(), charge)?;
    cx.write(&deal, Kind::Paid, json!({ "accepted": "acknowledged" })).await
});

me.on_deadline(Role::Paymaster, Window::Review, |deal, cx| async move { /* silence */ });

me.on_request::<Approve, _>(|from, ask, cx| async move { /* check, write approved */ });

me.run().await
```

A handler that fails is run again. Writing an entry twice is safe: the record
refuses the second as `wrong_state`, which the SDK treats as already done.
Anything else a handler does more than once (a card charge) it must guard
itself, keyed on the deal and the entry's number. The SDK's state store has a
"once" helper for that.

A party's side of the same SDK is the calls the old agreements SDK had:
propose, accept, deliver, acknowledge, ask for changes, dispute, respond.

## Cards

A card is a small signed document: identity, kind (`paymaster`,
`adjudicator`), fee or price, sealing key, the windows it keeps, and until
when it holds. A service hands its card to whoever asks over the relay.
Dulybound keeps a directory of the cards it offers by default (in the
indexer). A proposal already carries the fees in the clear, so a card that
changes later does not change a deal.

## The relay

Core, and its own app in this repo. It delivers small signed messages between
identities, sealed to the reader, and keeps them until read or expired. It is
not built on the SDK, because the SDK stands on it. Large content does not go
through it: it goes to the deal's store.

**Censorship.** The relay can refuse or drop messages. It cannot read them, so
it can discriminate by identity but not by content. What limits the harm:

- Nothing that decides a deal's outcome depends on the relay alone. Entries go
  to the record; a dispute the record refuses goes to the gate.
- What the relay carries (terms before a deal, approval requests, cards) can
  be retried, and a failed delivery is visible to the sender.
- Later, a card can name more than one relay. Not now.

## What the record must add

- **Deals that name me, from a cursor**: `GET /v1/deals?after=<cursor>&wait=`,
  ordered by place in the log, so a service follows new entries without
  polling each deal.
- **The wide feed**, for identities listed in `RECORD_FEED_READERS`.
- **The relay** as a second app here.
- Still open from before: `add-entries` for the gate, signed stamps, the gate
  serving its copy.

## Repos

| Repo | Holds |
|---|---|
| `dulybound-record` | Record, gate, relay, `record-core`, `record-client` |
| `dulybound-sdk` | The Rust SDK (new) |
| `dulybound-services` | Default paymaster and adjudicator, on the SDK (new) |
| `dulybound-index` | The indexer, on the SDK (new) |
| `dulybound-app` | The app; reads the indexer, talks to the paymaster over the relay or the paymaster's own pages |
| `browserid-pay` | Left as is. Production keeps running from it until the new services replace it. Branch `record` is a reference only |

## Not carried over

Provider listings on a ledger, attestations, the forum, SBO envelopes, the
daemon, genesis policy, `/api/look` nudges, services' `/.well-known`
documents, and the "manager" as a separate web service (see open questions).

## Open questions

1. **A grant's audience for a service with no web address.** Grants name an
   audience, today a web origin. A person granting an agent "ask this paymaster
   to approve deals for me" needs an audience for the paymaster. Proposal: the
   service's identity as the audience. Needs checking against browserid-ng.
2. **The manager.** Today a person's manager (the Dulybound app) holds limits
   and asks the paymaster on the agent's behalf. Proposal: limits live in the
   grant the person gives the agent, and the paymaster enforces them when the
   agent asks. The app only issues and shows grants.
3. **Funding and card payments** need pages a person visits. Proposal: they
   are the default paymaster's own pages inside the Dulybound app, outside the
   protocol.
4. **The JavaScript side.** `@dulybound/record` exists and verifies. Agents
   in Claude connect through an MCP server. Proposal: that server is a Rust
   binary on the SDK; no JavaScript SDK until someone needs one.
5. **Sealing.** Keep ML-KEM-768 sealing as it is in browserid-pay's `seal`
   (reference only), re-specified in `docs/entries.md`.

## Build order

1. Record: deals-that-name-me cursor feed, wide feed, tests.
2. Relay in this repo, with its message format specified.
3. `dulybound-sdk`: identity, record client and hooks, relay, state, cards.
   Tested against `record-dev` grown to include a relay.
4. `dulybound-services`: paymaster (test money first), then adjudicator.
5. `dulybound-index`.
6. Dulybound app and the MCP server on the new pieces.
7. End-to-end speed run on staging, against run 12 (123 s).

## Starting a fresh session

- Read this file, then `docs/design.md` and `docs/entries.md`.
- Beans: epic "Services on one SDK" in this repo has the steps.
- Staging is up: `record-staging`, `witness-staging`, `gate-staging` under
  `dulybound.org`. Apps are declared in `~/src/sandmill-infra/apps/hobby/`.
- Run cargo through `ssh localtest`. Built binaries stall if started from the
  normal shell, so tests that spawn `record-dev` go through it too.
- For the rules a paymaster and adjudicator keep, read browserid-pay's
  `crates/paymaster/src/agreements.rs`, `crates/judge/src`, and
  `sdk/agreements/test` on branch `record`. Read, do not copy.
- Two things learnt on that branch: the record returns bodies in canonical
  key order, so compare JSON by value; entries of one deal often share a
  second, so order by place in the log.
