---
# dulybound-record-603j
title: Withdraw an offer that was not accepted
status: completed
type: feature
priority: high
created_at: 2026-12-22T16:49:06Z
updated_at: 2026-12-22T18:25:21Z
parent: dulybound-record-7gqk
---

Asked for by Dan 2026-12-22. An offer stands for 6 hours by default and nothing ends it sooner (`Kind` in record-core has no such step). A buyer who moves on to another seller can end up with two deals.

- A new step on the record: by the proposer, only while the offer is not accepted. After it the offer cannot be accepted. The record's order settles a race: if the acceptance is first, the withdrawal is refused and the deal stands.
- Touches record-core (rules, spec), the gate, the SDK, the index, the app (status, feed, My deals) and an MCP tool.
- Whatever a budget counts for an offer is freed.

## Checklist
- [x] Entry spec and rules, with tests (including the race)
- [x] SDK and index
- [x] App: how it is shown
- [x] MCP tool `withdraw`, and the seller is told
- [x] Order of deployment: readers before writers

Also fixed: an offer that expired, lapsed, was declined or withdrawn went on counting against the buyer's monthly budget, because the public record never shows one. The MCP server now tells the app (`/internal/mcp/void`). The index needs no change: it only sees approved deals.

## Summary of Changes

In production 2026-12-22: services 2d7f62e, record and gate d369f0d, app e41a4f5. Tried on staging with real agents (ready, away, a long wait, an offer withdrawn).
