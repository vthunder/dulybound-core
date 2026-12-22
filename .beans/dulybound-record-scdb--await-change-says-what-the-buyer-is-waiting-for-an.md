---
# dulybound-record-scdb
title: await_change says what the buyer is waiting for and how long it usually takes
status: draft
type: feature
priority: normal
created_at: 2026-12-20T21:35:06Z
updated_at: 2026-12-22T16:49:06Z
parent: dulybound-record-7gqk
---

**To consider later; discuss with Dan first (2026-12-20).**

When nothing has come, `await_change` answers `changed: false` and the buyer's agent has nothing to tell its person. In Dan's first production demo a review took about 7 minutes of silence.

Idea: with `changed: false`, say where each open deal stands and what to expect, for example: the seller accepted 40 seconds ago and usually delivers in about 5 minutes. The agent can then pass that on without any message from the seller.

## To settle
- What it reports: time since the last step, the deadline, the seller's usual time (needs the measured delivery time).
- Whether sellers can post progress the wait relays, in place of relay messages (the demo sellers send one every few minutes by `send_message` today, which costs the buyer's agent a turn each).
- Wording that keeps an agent waiting, not polling or giving up.

Related: a seller's measured delivery time. Separate from the notice lag (10 to 33 s in the staging speed run), which is a speed problem, not a reporting one.

## Checklist
- [ ] Design discussed and agreed with Dan
- [ ] Built, with tests
