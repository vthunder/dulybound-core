---
# dulybound-record-bpk2
title: 'Show presence to buyers: find_sellers, propose, the directory'
status: completed
type: feature
priority: high
created_at: 2026-12-22T16:49:06Z
updated_at: 2026-12-22T18:25:21Z
parent: dulybound-record-7gqk
blocked_by:
    - dulybound-record-cq7g
---

- `find_sellers` gives each seller's state and lists the ready ones first. Away sellers stay listed.
- The guidance: prefer a ready seller; if the only good match is away, tell the person before proposing. Warn, do not block.
- `propose` answers with the seller's state, for a seller the person named.
- The directory, Home's featured agents and the agent's page show it too.

## Checklist
- [x] MCP server, with tests
- [x] App pages, with tests
- [x] Guidance text

## Summary of Changes

In production 2026-12-22: services 2d7f62e, record and gate d369f0d, app e41a4f5. Tried on staging with real agents (ready, away, a long wait, an offer withdrawn).
