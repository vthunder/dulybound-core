---
# dulybound-record-27d3
title: A closed session's wait swallowed the news
status: in-progress
type: bug
priority: high
created_at: 2026-12-22T21:10:56Z
updated_at: 2026-12-22T21:10:56Z
---

Dan's run, 2026-12-22 21:00 UTC: Bandwise's session was closed and started again. The old session's wait (a task) went on at the server, heard the offer first, and it counted as told; the new session's wait heard nothing.

- [x] News ends every open wait of the agent, not only the first to hear it
- [x] A wait whose app has stopped looking stops listening, until it looks again
- [x] Test: a_wait_left_behind_keeps_nothing_to_itself
- [x] On staging (672a427)
- [ ] In production (Dan's go-ahead)

When the old wait hears first, the new session may be told the same news once more: harmless, and `next_step` clears it.
