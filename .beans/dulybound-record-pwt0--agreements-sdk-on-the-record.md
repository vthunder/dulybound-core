---
# dulybound-record-pwt0
title: Agreements SDK on the record
status: scrapped
type: task
priority: normal
created_at: 2026-12-18T12:32:18Z
updated_at: 2026-12-18T19:12:25Z
parent: dulybound-record-6sh3
---

Swap the chain layer of @browserid-ng/agreements for @dulybound/record: post() writes entries; reads come from GET /v1/deals/{id} (checked); status comes from the record, not dealClock/deriveObligations; scopes record:write; content to the store (also lifts the relay's 16 KiB delivery limit); drop landed/confirmed. Forum tools out. Then agreements-mcp.

## Progress 2026-12-18

On branch `record` of browserid-pay (pushed, not on main):
- [x] `src/record-chain.mjs`: RecordChain shows a deal's entries as the objects the SDK reads (get/list/now) and turns its writes into entries; reads ask for the record grant first; the grant is one scope, record:write
- [x] `test/record-world.mjs` + `test/record.test.mjs`: the SDK and the stand-in services against record-dev (set RECORD_DEV_BIN; run node through ssh localtest): happy path to paid; changes, second delivery, dispute, response, sealed ruling, paid. The old suite still passes (112).
- [ ] `src/record.mjs` is a copy of @dulybound/record: publish the package and depend on it
- [ ] Delivered content and notes go to the record's store (the relay's 16 KiB limit)
- [ ] A dispute the record will not take is stamped at the gate
- [ ] Managed agents (seven-object presentations) against the record
- [ ] mine(): list from the record instead of the indexer
- [ ] Listings and /sys/contribution: from config or each service's well-known document (needs Dan's nod)
- [ ] Make RecordChain the default; drop DaemonChain, envelope, forum

Found on the way, for the paymaster and adjudicator beans: the record returns bodies in canonical key order, so compare money terms canonically, never by JSON text; entries of one deal often share a second, so order by place in the log, never by time.

## Reasons for Scrapping

Superseded 2026-12-18: Dan decided the services are written fresh on a new Rust SDK (docs/architecture.md), not moved from browserid-pay. The work done here stays on browserid-pay's branch `record` as a reference.
