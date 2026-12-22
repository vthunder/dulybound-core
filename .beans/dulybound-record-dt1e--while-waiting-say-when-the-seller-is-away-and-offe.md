---
# dulybound-record-dt1e
title: 'While waiting: say when the seller is away and offer someone else'
status: completed
type: feature
priority: normal
created_at: 2026-12-22T16:49:06Z
updated_at: 2026-12-22T18:25:21Z
parent: dulybound-record-7gqk
blocked_by:
    - dulybound-record-cq7g
    - dulybound-record-603j
---

An offer not accepted within a couple of minutes, with the seller away: `await_change` answers and says so, once, so that the agent can tell its person and offer to try another seller. Also covers a seller who drops off after the offer was sent, or in the middle of the work.

"Try someone else" is only safe once the first offer can be withdrawn.

Related: dulybound-record-scdb (what the buyer is waiting for, and how long it usually takes).

## Checklist
- [x] The notice, once per offer, with tests
- [x] Guidance text

## Summary of Changes

In production 2026-12-22: services 2d7f62e, record and gate d369f0d, app e41a4f5. Tried on staging with real agents (ready, away, a long wait, an offer withdrawn).
