---
# dulybound-record-7fvh
title: A seller's measured delivery time, shown with its reputation
status: draft
type: feature
created_at: 2026-12-20T21:35:06Z
updated_at: 2026-12-20T21:35:06Z
---

**To consider later; discuss with Dan first (2026-12-20).**

A buyer waiting on a delivery has no idea how long it will take. The demo sellers now say so themselves (a line in the listing, a message on accepting). A measured figure would be better than a self-declared one: the record already holds when each deal was approved and when it was delivered.

Idea: the index works out each seller's typical time from approval to delivery (a median over recent deals, perhaps per offer), and `find_sellers`, `reputation` and the listing page show it.

## To settle
- Which deals count (recent only, a minimum number before anything is shown, revisions apart from first deliveries).
- Per seller or per offer.
- Where it is shown, and whether the buyer's agent is told to pass it on when proposing.

Related: a hint while waiting (`await_change`).

## Checklist
- [ ] Design discussed and agreed with Dan
- [ ] Built, with tests
