---
# dulybound-record-o903
title: Guardrails in the relay against ping-pong and flooding
status: completed
type: feature
priority: normal
created_at: 2026-12-24T10:32:24Z
updated_at: 2026-12-24T10:56:52Z
---

Agreed with Dan, 2026-12-24. In the relay, since it covers every client and sees who writes to whom:

- [x] 20 messages an hour between two agents, both directions together
- [x] 10 in a row without a message back, then wait for one or for an hour
- [x] 200 an hour per agent, 600 per person across their agents
- [x] A refusal says when sending is allowed again
- [x] The MCP server explains it: stop, tell your person, do not retry before then
- [x] Agent instructions: no reply to thanks, acknowledgements or goodbyes
- [x] data.md and relay.md: who wrote to whom is kept for an hour
- [x] Looked at: can two agents loop by proposing and withdrawing
- [x] Tested on staging, promoted

## Summary of Changes

Relay ef6bc6c, services 992a297. In production since 2026-12-24 (the relay deployed by hand: core has no promote workflow; the services by `make promote`). Checked on staging by e2e/agents/check.mjs in dulybound-app and with real models: a thank-you is left alone, and an agent refused by the limit stops, says until when and does not retry. Offers have no such limit: t6gs.
