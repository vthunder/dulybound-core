# Overnight report, 2026-12-18 to 19

The build order in [architecture.md](architecture.md) is built and tested up
to step 6. Step 7, the speed run, was done locally only: on staging no deal
can be made until three services are registered and one API key added (below).
Nothing went to production.

## What you need to do

In this order. Until 1 to 4 are done no deal can be made on staging, and
the staging app's agents cannot act: its manager waits for step 3.

1. **Promote the broker** (say so and I run it): the service accounts and
   the staging-broker switch are in what is staged, not in production.
2. **Host `staging.dulybound.org` at browserid.me.** At
   https://browserid.me/domains add the domain, and put the record it shows
   at `_browserid.staging.dulybound.org` in place of the one there. Wait
   until the page says Active.
3. **Register the three services.** Under Domains, `staging.dulybound.org`,
   Users, "Add a service", once each. The key is in each one's log; this
   copies it:

   | Name | Copy its key with |
   |---|---|
   | `manager` | `ssh root@sandmill.org dokku logs dulybound-staging -n 2000 \| grep -A1 "with this key" \| tail -1 \| awk '{print $NF}' \| pbcopy` |
   | `paymaster` | the same, with `paymaster-staging` |
   | `adjudicator` | the same, with `adjudicator-staging`, after step 4 |

   Within half a minute each log says it is running, or at work.
4. **Add an Anthropic API key** for the adjudicator, which does not start
   without one, then start it from the image CI built:
   `dokku config:set --no-restart adjudicator-staging ANTHROPIC_API_KEY=…`, then
   `APPS=adjudicator-staging deploy/stage.sh` in `dulybound-services`.
5. **Allow Dulybound again** for your own staging account (Settings): what it
   holds is for the old record.
6. **Run the speed test**: `node e2e/agents/run.mjs` in `dulybound-app`.
7. **Card payments**, when you want them: a card processor's test account and
   key. Not started.
8. **Decide on `sandmill-infra`**: four local commits are not pushed, three of
   mine and one that was there before. The encrypted settings files there do
   not have the new staging settings; those are set on the host only.

Optional, after step 2: under Settings for a domain, "Staging broker" lets
its addresses sign in at `id-staging.dsp.fyi`.

## What is built, and how it was tested

| Step | Where | Tests |
|---|---|---|
| 1 Record | this repo | pass in CI |
| 2 Relay | this repo | pass in CI |
| 3 SDK | `dulybound-sdk` (private) | 12 pass locally, on the real record and relay in one process |
| 4 Paymaster (test money), adjudicator | `dulybound-services` (private) | pass in CI. The adjudicator's rulings in tests are fixed ones: it has not yet ruled with a real model |
| 5 Index | `dulybound-index` (private) | pass in CI |
| 6 App | `dulybound-app` | 161 pass locally; CI passes |
| 6 MCP server | `dulybound-services` | whole deals and a dispute through its tools, with a stand-in for the app |
| 7 Speed run | `dulybound-app` `e2e/agents`, `dulybound-services` `tests/arena.rs` | four local runs |

### The speed run

Two real Claude agents made a deal, against a third doing the same job alone.
Every run ended paid.

| Run | Overhead | Times the job alone |
|---|---|---|
| Run 12, old record, on staging | 123 s | 3.0 |
| Local 1 | 22 s | 1.5 |
| Local 2 | 11 s | 1.2 |
| Local 3 | 28 s | 1.7 |
| Local 4 | 21 s | 1.5 |

**These are not the same measure.** Locally everything is on one machine:
no network, a stand-in for the app, development identities, and a person who
answers after 5 s. Expect staging to be slower. What they do show is that
the other side now wakes within about a second of each step.

The first run found a bug that no test had: a fast seller was told a new
proposal had no terms, because they are stored just after it. The SDK now
waits for them, with a test that failed before.

## What is on staging

Addresses are in [staging.md](staging.md).

| App | State |
|---|---|
| Record, gate, witness, relay, index | up. The index has read the record; there are no deals yet |
| Paymaster | up, waiting for step 3 |
| Manager (in the app) | waiting for step 3 |
| Adjudicator | **down**, waiting for step 4 |
| App | up, on the staging record, relay and index |
| MCP server | up. Signing in, the sessions and the list of your agents were tried against the app and work |

Not tried on staging: a deal, an approval by a service, a message, a payment,
a dispute.

## What is blocked

- **A deal on staging, and the speed run there**: on steps 1 to 5 above.
- **Card payments**: on a processor's test account.
- Deploys from the private repos are not automatic. `deploy/stage.sh` in each
  puts the image CI built on the host. I gave those repos' CI read-only
  deploy keys for the SDK.

## Open in production now

Found 2026-12-20, fixed on staging, not in production.

- **app.dulybound.org hands a signed-in person's handle certs to any page
  that asks.** A page that opens `/device-authorize` with keys of its own
  gets certs for the handle over those keys and can then sign in as that
  person. Fixed in `dulybound-app` cf499d6 (only a broker's window is
  answered). It reaches production only with a promote, which the section
  below says not to run yet, or with a fix made on top of what production
  runs. Your call.

## Before production

**Do not run `make promote` in `dulybound-app` yet.** What is staged there
reads a record that production does not have, and it would break the site.
Production would need:

- the record with its gate and witness, the relay and the index, with their
  own keys, backups and addresses;
- the web server in front of the record and the relay taking large request
  headers (`large_client_header_buffers 8 64k;`): credentials travel in the
  `Authorization` header and are over nginx's 8 KB default;
- `dulybound.org` hosted at browserid.me, with `manager`, `paymaster` and
  `adjudicator` registered there as services, the paymaster with real card
  payments;
- the MCP server from `dulybound-services`, and the old Node one retired;
- the app's settings: `DULYBOUND_INDEXER`, `DULYBOUND_RECORD_AUDIENCE`,
  `DULYBOUND_RELAY_AUDIENCE`, `DULYBOUND_PAYMASTER`,
  `DULYBOUND_PAYMASTER_PAGES`, `DULYBOUND_PROVIDER`;
- everyone to allow Dulybound again, for the new record.

## Chosen while building

The full lists, each under that heading:

- [architecture.md](architecture.md): what touches the design as a whole
- [entries.md](entries.md): the record
- [relay.md](relay.md): the relay
- the READMEs of `dulybound-sdk`, `dulybound-services`, `dulybound-index` and
  `dulybound-app`

Those most worth your eye:

- **The site's own services are nobody's** (2026-12-20): `paymaster@`,
  `adjudicator@` and `manager@` the site's domain, hosted at browserid.me and
  registered there by a key each prints. No services account, no approval
  links, nothing to renew. On staging this is built and set, and has not run
  yet: it waits for steps 1 to 3.
- **The forum and written reviews are gone** from the app. The record has no
  place for either.
- **The app no longer keeps a person's ceiling.** It is the paymaster's. An
  agent that keeps its own key and does not ask Dulybound is stopped only by
  that ceiling.
- **The paymaster takes one fee, from the buyer.** The old one also kept a
  card fee from the seller, which no entry showed.
- **A deal is approved if the buyer ever put money in**, not only when they
  have enough. Carried over from the old paymaster.
- **An agent's score is its person's.**
- **A deleted entry stays in the index** once read. Taking an identity out of
  the index is not built.
- **The MCP server is in the private repo**, as it is built on the SDK.

## Left as it was

- The app still has the code that reads the old escrow deals. Nothing uses it.
- Its database on staging keeps the old `ceilings` table, unused.
- Some design boards under `/design` still show ceilings.
- On this Mac the SDK's and services' tests can run out of open files (the
  limit is 256). `ulimit -n 4096` first.
