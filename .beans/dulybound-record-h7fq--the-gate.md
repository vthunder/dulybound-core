---
# dulybound-record-h7fq
title: The gate
status: in-progress
type: feature
created_at: 2026-12-18T12:24:06Z
updated_at: 2026-12-18T12:24:06Z
---

crates/record-gate: countersigns states after fetching and checking the log's lines, stamps lines, refuses to sign when a stamped line is left out.

- [x] add-checkpoint (C2SP tlog-witness wire), copy of the log, root check
- [x] stamp endpoint, hand-over to the log, the one-minute rule
- [x] Deals: a stamped line holds a place; the dispute counts from the stamp
- [ ] Staging: gate-staging.dulybound.org countersigns the staging log
- [ ] tlog-mirror add-entries instead of fetching
- [ ] Signed stamps; stamps only for signed-in identities, rate-limited each
- [ ] Serve the copy (tiles) from the gate
