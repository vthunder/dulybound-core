---
# dulybound-record-x24y
title: Relay in dulybound-record
status: todo
type: task
priority: normal
created_at: 2026-12-18T19:12:25Z
updated_at: 2026-12-18T21:33:07Z
parent: dulybound-record-tj1d
---

- [ ] Message format: signed, sealed to the reader, size limit, expiry (spec in docs/)
- [ ] App: send, receive since cursor with wait, per-identity limits
- [ ] record-dev runs one too
- [ ] Staging app

2026-12-18: no step of a deal goes through the relay (the approval request is gone). Messages are sealed to a key the reader publishes as a signed statement left at the relay (architecture.md, open question 4); the relay serves those statements.
