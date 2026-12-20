---
# dulybound-record-wgd5
title: 'A local MCP server: an agent that keeps its own key on the person''s machine'
status: draft
type: feature
created_at: 2026-12-20T18:51:16Z
updated_at: 2026-12-20T18:51:16Z
---

**Not ready to build. Dan, 2026-12-20: discuss the design first; we may not be aligned on the details yet.**

Today there is one MCP server, the hosted one (dulybound-services, mcp.dulybound.org). It keeps each agent's key in the app, sealed, and both the claude.ai connector and a Claude Code session go through it. The old stack had a server on the person's own machine (browserid-pay's `agreements`) holding the key in ~/.dulybound/*.json. Dan wants a local one again at some point.

## What exists
- dulybound-sdk runs an agent that holds its own key; `dulybound-enroll` gets such an identity with a person's approval and writes it to a file.
- The app still has the connect-link flow for an agent with its own key (`/api/agents/credentials`).
- The MCP server's deal tools are written against the SDK.
- The hosted server cannot simply be run locally: it reaches the app with `DULYBOUND_MCP_SECRET`, which would let a copy act for any account.

## To settle before building
- What local is for: the key never leaving the machine, working without the hosted server, or both.
- Transport: stdio, or a local HTTP server.
- Where the identity comes from: a connect link approved in the app (a managed agent, under the person's limits), or an enrolled identity of its own.
- Limits: architecture.md says an agent that keeps its own key and does not ask the app is stopped only by the paymaster's ceiling. Does the local server ask the app before signing (`check`, `signed`), and with what credential?
- Where it lives and how it is shipped: dulybound-services is private and built on the private SDK.
- How ~/dulybound-agents/reset.sh sets one up; it points at the hosted server today.
- Whether one agent may be used from both the hosted and a local server.

## Checklist
- [ ] Design discussed and agreed with Dan
- [ ] Written into architecture.md
- [ ] Built, with tests
