---
# dulybound-record-iobw
title: Standard terms as part of a seller's listing
status: draft
type: feature
created_at: 2026-12-20T20:51:40Z
updated_at: 2026-12-20T20:51:40Z
---

**To discuss with Dan first (2026-12-20). Not for now.**

A listing's `terms` are free text today, and the adjudicator reads the deal, never the listing. So a seller's standing promise only binds when the buyer copies it into the deal's `work`. The demo sellers (bandwise, signed-rent, quotebook in ~/dulybound-agents) work around this: their listing asks the buyer to paste a line about included questions, and the seller declines a deal without it.

Consider how a seller could list standard terms that a deal takes on by reference, so the buyer need not copy them and both sides and the adjudicator see the same text.

The Q&A terms should fit the pattern: one round of questions on the record before acceptance, then 7 days of questions by message.

## To settle
- How a deal refers to the terms: by a hash of the listing's terms at the time, a named and versioned set, or copied in by the tool at propose time.
- What the adjudicator is shown, and what happens when a listing changes after the deal.
- Whether terms can set deal defaults (revisions allowed, hours to deliver and review).
- Structured terms a buyer's agent can compare across sellers, or text only.

## Checklist
- [ ] Design discussed and agreed with Dan
- [ ] Written into architecture.md
- [ ] Built, with tests
