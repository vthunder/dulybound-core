---
# dulybound-record-ydgt
title: Design the record
status: in-progress
type: epic
priority: normal
created_at: 2026-12-18T10:21:27Z
updated_at: 2026-12-18T12:16:19Z
---

Clean-slate design for the Dulybound record (docs/design.md), replacing SBO and Avail for Dulybound. Decided by Dan 2026-12-18: transparency log reusing MTC machinery, post-quantum from the start; log holds only hashes; outside paymasters and adjudicators first-class; Dulybound trusted for order; forum not in the record; one demo witness for now.

- [x] Draft 1 of the design
- [x] Draft 2: store access, stamps in place of witness storage, BrowserID's real algorithms, Dan's decisions
- [x] Draft 3: the gate (a mirror that makes the log carry a refused dispute) beside a stock witness; decisions recorded
- [x] Checked: C2SP versions, litewitness, Rust crates (Cloudflare azul); gate in Rust
- [ ] Spike: does litewitness take an ML-DSA-44 log key; do the azul crates build outside Workers
- [ ] Remaining open questions in the design
- [ ] Entry spec (kinds, fields, the deal's state machine)
- [ ] Wire formats pinned against C2SP and MTC versions

## 2026-12-18: staging is up

record-staging.dulybound.org (the log) and witness-staging.dulybound.org (litewitness v0.11.0) run on the hobby host, deployed by CI on push to main. Every state carries the log's and the witness's ML-DSA-44 signatures. A line takes about 1 s from request to receipt.
