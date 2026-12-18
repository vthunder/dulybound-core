---
# dulybound-record-y1jo
title: 'dulybound-sdk: the Rust SDK (new repo)'
status: completed
type: task
priority: normal
created_at: 2026-12-18T19:12:25Z
updated_at: 2026-12-18T22:23:50Z
parent: dulybound-record-tj1d
---

- [x] Settle open questions 1 and 2 of docs/architecture.md with Dan (grant audience for a service; the manager)
- [x] Identity and grants
- [x] Record hooks from a saved cursor; deadline hooks on the record's clock
- [x] Writes with refusals by rule; the once helper
- [x] Relay requests and replies
- [x] Content, sealing, cards, state store
- [x] Party calls: propose, accept, deliver, acknowledge, changes, dispute, respond
- [x] Tests against record-dev

2026-12-18: Host/Agent split (many identities in one process), hooks delivered per deal with parking, per-agent limits checked before signing, expiry warnings for the 90-day certificate and grants. See architecture.md 'What the SDK gives' and open questions 2 and 6.

## Summary of Changes

~/src/dulybound-sdk (private, vthunder/dulybound-sdk). Open question 1 was not needed (the only audiences are the record and the relay); question 2 follows the proposal in architecture.md: limits in the SDK behind a Guard trait, the person's ceiling at the paymaster. Choices are in its README. Testing it found that a spent presentation blocked everyone's reads made in the same second; fixed in dulybound-identity::mark.
