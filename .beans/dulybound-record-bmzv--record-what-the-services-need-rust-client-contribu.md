---
# dulybound-record-bmzv
title: 'Record: what the services need (Rust client, contribution floor, operator feed)'
status: completed
type: task
priority: normal
created_at: 2026-12-18T12:32:18Z
updated_at: 2026-12-18T19:12:25Z
parent: dulybound-record-6sh3
---

- [x] crates/record-client: sign an entry with a browserid identity, write, read and check a deal
- [x] Deal::open enforces the contribution floor genesis enforced (amount >= 0.01 and percentage >= 0.01, fn=max)
- [ ] Operator-only feed of deals' public parts for the indexer (pending Dan)

- [x] crates/record-dev: for tests only, the record on localhost with a made-up issuer (loopback only, in no image), so clients in other languages test against the real rules
- [x] A deal's id is the hash of the proposal's body (the ids agents have today); GET /v1/time; entries say who they were written for

## Summary of Changes

record-client, the contribution floor, record-dev, /v1/time and the proposal-body deal id are done. The operator feed moved to the new epic as the wide feed (docs/architecture.md).
