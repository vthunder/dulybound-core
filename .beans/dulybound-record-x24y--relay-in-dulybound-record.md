---
# dulybound-record-x24y
title: Relay in dulybound-record
status: in-progress
type: task
priority: normal
created_at: 2026-12-18T19:12:25Z
updated_at: 2026-12-18T22:10:37Z
parent: dulybound-record-tj1d
---

- [x] Message format: signed, sealed to the reader, size limit, expiry (spec in docs/)
- [x] App: send, receive since cursor with wait, per-identity limits
- [x] record-dev runs one too
- [ ] Staging app

2026-12-18: no step of a deal goes through the relay (the approval request is gone). Messages are sealed to a key the reader publishes as a signed statement left at the relay (architecture.md, open question 4); the relay serves those statements.

## Where it stands

Built and tested: crates relay-core, relay, relay-client; record-dev runs one; docs/relay.md.

Blocked: the staging app. Creating an app on the hobby host needs the admin key, which is only on Dan's laptop. CI builds and pushes the image; the deploy waits for the repo variable RELAY_STAGING=yes. Steps: copy deploy/relay/relay-staging.conf to sandmill-infra/apps/hobby/, PROFILE=hobby bin/apply-apps.sh root@sandmill.org relay-staging, dokku config:set relay-staging RELAY_AUDIENCE=https://relay-staging.dulybound.org, gh variable set RELAY_STAGING -b yes, run the stage workflow.
