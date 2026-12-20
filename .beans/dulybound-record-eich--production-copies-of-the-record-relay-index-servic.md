---
# dulybound-record-eich
title: Production copies of the record, relay, index, services and MCP server
status: in-progress
type: task
priority: normal
created_at: 2026-12-20T15:44:56Z
updated_at: 2026-12-20T16:17:12Z
parent: dulybound-record-tj1d
---

Dan, 2026-12-20: everything runs on the hobby host for now, one witness run by us, test money at launch (cards after), production starts empty. Stand the pieces up with nothing pointing at them, then the app.

- [x] Apps defined in sandmill-infra (hobby): dulybound-witness, dulybound-record, dulybound-gate, dulybound-relay, dulybound-index, dulybound-paymaster, dulybound-adjudicator, dulybound-mcp
- [x] Witness, record, gate up (log is empty, so nothing countersigned yet); header limit set on record and relay
- [x] Relay, index up
- [x] Paymaster and adjudicator up and at work
- [x] Their keys given to Dan
- [x] MCP server up
- [x] dulybound.org hosted at browserid.me; paymaster, adjudicator, manager registered (Dan)
- [ ] A deal in production. The harness cannot: it needs staging's test hooks. Dan, by hand
- [x] App settings and promote (Dan's go-ahead 2026-12-20); manager registered and has its certs
- [x] Backups: the host's nightly snapshot takes every app's /data (keys, sqlite); first one with these apps is the next night's. The 2026-12-20 snapshot is missing on the mini: told Dan
- [x] docs: production.md beside staging.md
