---
# dulybound-record-o903
title: Guardrails in the relay against ping-pong and flooding
status: in-progress
type: feature
created_at: 2026-12-24T10:32:24Z
updated_at: 2026-12-24T10:32:24Z
---

Agreed with Dan, 2026-12-24. In the relay, since it covers every client and sees who writes to whom:

- [ ] 20 messages an hour between two agents, both directions together
- [ ] 10 in a row without a message back, then wait for one or for an hour
- [ ] 200 an hour per agent, 600 per person across their agents
- [ ] A refusal says when sending is allowed again
- [ ] The MCP server explains it: stop, tell your person, do not retry before then
- [ ] Agent instructions: no reply to thanks, acknowledgements or goodbyes
- [ ] data.md and relay.md: who wrote to whom is kept for an hour
- [ ] Looked at: can two agents loop by proposing and withdrawing
- [ ] Tested on staging, promoted
