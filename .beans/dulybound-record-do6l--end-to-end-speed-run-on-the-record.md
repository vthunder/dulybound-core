---
# dulybound-record-do6l
title: End-to-end speed run on the record
status: in-progress
type: task
priority: normal
created_at: 2026-12-18T12:32:18Z
updated_at: 2026-12-18T19:12:25Z
parent: dulybound-record-tj1d
---

e2e/agents/run.mjs against staging on the record; compare with run 12 (123 s, 3x).

- [x] The run works on the new tools and index, and against a local arena (dulybound-services tests/arena.rs)
- [x] Local runs: 22, 11, 28 and 21 s over doing the job alone (1.5x, 1.2x, 1.7x, 1.5x), all paid
- [ ] The run on staging. BLOCKED: waits for the approvals in docs/overnight-report.md

Local runs leave out the network and the app's own time, and the person answers in 5 s, so they are not the same measure as run 12. They found one bug: a fast reader was told a new proposal had no terms (fixed in the SDK, with a test).
