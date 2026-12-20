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
- [ ] Paymaster up, waiting to be registered; adjudicator waits for ANTHROPIC_API_KEY (Dan)
- [ ] Paymaster and adjudicator up; their keys given to Dan
- [x] MCP server up
- [ ] dulybound.org hosted at browserid.me; services registered (Dan)
- [ ] Speed test against the production pieces
- [ ] App settings and promote (needs Dan's go-ahead); manager's key given to Dan
- [ ] Backups of the record's data
- [x] docs: production.md beside staging.md
