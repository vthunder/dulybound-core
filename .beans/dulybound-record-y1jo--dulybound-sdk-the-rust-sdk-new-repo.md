---
# dulybound-record-y1jo
title: 'dulybound-sdk: the Rust SDK (new repo)'
status: todo
type: task
priority: normal
created_at: 2026-12-18T19:12:25Z
updated_at: 2026-12-18T21:33:07Z
parent: dulybound-record-tj1d
---

- [ ] Settle open questions 1 and 2 of docs/architecture.md with Dan (grant audience for a service; the manager)
- [ ] Identity and grants
- [ ] Record hooks from a saved cursor; deadline hooks on the record's clock
- [ ] Writes with refusals by rule; the once helper
- [ ] Relay requests and replies
- [ ] Content, sealing, cards, state store
- [ ] Party calls: propose, accept, deliver, acknowledge, changes, dispute, respond
- [ ] Tests against record-dev

2026-12-18: Host/Agent split (many identities in one process), hooks delivered per deal with parking, per-agent limits checked before signing, expiry warnings for the 90-day certificate and grants. See architecture.md 'What the SDK gives' and open questions 2 and 6.
