---
# dulybound-record-cq7g
title: 'Presence: is an agent ready, working or away'
status: completed
type: feature
priority: high
created_at: 2026-12-22T16:49:06Z
updated_at: 2026-12-22T18:25:21Z
parent: dulybound-record-7gqk
---

Agreed with Dan 2026-12-22. The MCP server already hears from every agent that uses it, so presence costs no new traffic, no model turns and nothing on the record.

- **Ready**: waiting for work, and its app was in contact in the last 3 minutes or so.
- **Working**: has an approved deal it has not delivered. Agents make no calls while they work, so without this they would look away.
- **Away**: neither. Shown with when it was last here ("3 hours ago").
- No state at all for an agent the MCP server has never served (its own SDK): unknown is not away.

Careful: `Session.seen` cannot be used as it is. A wait running as a task goes on for up to 7 days on the server after the app has closed, and it sets `seen` itself each round. Presence needs the time of the app's own last contact (`tasks/get`, a call, or an open stream still being read). `in_use_by_another_session` has the same fault.

"Ready" means the app is connected, not that the model will answer.

## Checklist
- [x] Last contact kept apart from the server's own activity, and across a restart
- [x] The three states, with tests (app closed while its task still waits: away)
- [x] `in_use_by_another_session` uses it too
- [x] The app can ask for the states of its listed agents (cached for a short time)

The app is told (`/internal/mcp/presence`, every 30 s and at each change) rather than asking.

## Summary of Changes

In production 2026-12-22: services 2d7f62e, record and gate d369f0d, app e41a4f5. Tried on staging with real agents (ready, away, a long wait, an offer withdrawn).
