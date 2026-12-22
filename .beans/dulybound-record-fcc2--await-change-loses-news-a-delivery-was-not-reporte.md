---
# dulybound-record-fcc2
title: 'await_change loses news: a delivery was not reported for 9 minutes'
status: completed
type: bug
priority: critical
created_at: 2026-12-22T16:49:06Z
updated_at: 2026-12-22T18:25:21Z
parent: dulybound-record-7gqk
---

Production, 2026-12-22 (UTC), deal agr_21dVtL_0COcbaYpuIP9cPu-RSHLnU4_djQs1-Kj8igQ. bandwise accepted 16:29:45 and delivered 16:31:34. The buyer (dan+claude-code-21354c) had four waits open as tasks; none answered. It learned of the delivery from `next_step` at 16:40:42.

Causes, in dulybound-services src/mcp/tools.rs `wait`:
- At its time limit a wait looks once more with `hear(all)`, which marks what it finds as told, and then answers `changed: false` whatever it found. `wait_as_task` throws away an answer with `changed: false`. So news found by that last look is lost to every wait.
- Waits of one agent block each other: `messages` holds the SDK's mailbox lock for a long read (25 s), and `hear` waits for that lock while holding `heard`. Four waits took 190 to 290 s instead of 120, which makes the last look the likely one to find the news.
- The app keeps every wait it started. The buyer's agent began eight and never cancelled one; news ends only one of them.

## Checklist
- [x] A test that fails on the old code (it failed on the blocking: `next_step` stood 18 s behind an open wait)
- [x] The last look says `changed: true` when it found something
- [x] A look does not wait behind another wait's long read (SDK `fetch`, `messages`)
- [x] Several waits of one agent: decide and build (share one wait, or end the older ones), checked with claude.ai and Claude Code
- [x] Tests; staging; promote when Dan says

Several waits: each stays its own, and a message is told once, so one piece of news ends one wait. `next_step` still shows unread messages.

## Summary of Changes

In production 2026-12-22: services 2d7f62e, record and gate d369f0d, app e41a4f5. Tried on staging with real agents (ready, away, a long wait, an offer withdrawn).

Also fixed: nginx held back the stream of a wait, so an app without tasks heard nothing and gave up after a minute (`x-accel-buffering: no`).
