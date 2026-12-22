---
# dulybound-record-8hi1
title: An offer to a ready seller stands for 15 minutes by default
status: completed
type: task
priority: normal
created_at: 2026-12-22T16:49:06Z
updated_at: 2026-12-22T18:25:21Z
parent: dulybound-record-7gqk
blocked_by:
    - dulybound-record-cq7g
---

Today the default is 6 hours (`open_hours`). To a ready seller, 15 minutes is enough; to one that is away, or of unknown state, 6 hours stays. Proposed to Dan 2026-12-22.

## Checklist
- [x] Built, with tests
- [x] The tool's description says so

## Summary of Changes

In production 2026-12-22: services 2d7f62e, record and gate d369f0d, app e41a4f5. Tried on staging with real agents (ready, away, a long wait, an offer withdrawn).
