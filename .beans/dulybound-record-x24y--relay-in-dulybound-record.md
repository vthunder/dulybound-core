---
# dulybound-record-x24y
title: Relay in dulybound-record
status: completed
type: task
priority: normal
created_at: 2026-12-18T19:12:25Z
updated_at: 2026-12-18T22:41:06Z
parent: dulybound-record-tj1d
---

- [x] Message format: signed, sealed to the reader, size limit, expiry (spec in docs/)
- [x] App: send, receive since cursor with wait, per-identity limits
- [x] record-dev runs one too
- [x] Staging app

2026-12-18: no step of a deal goes through the relay (the approval request is gone). Messages are sealed to a key the reader publishes as a signed statement left at the relay (architecture.md, open question 4); the relay serves those statements.

## Where it stands

Built and tested: crates relay-core, relay, relay-client; record-dev runs one; docs/relay.md.

Staging: relay-staging is created on the hobby host (2026-12-18, with Dan's laptop-admin key) and declared in sandmill-infra. CI deploys it.

2026-12-18: staged; https://relay-staging.dulybound.org/healthz answers.
