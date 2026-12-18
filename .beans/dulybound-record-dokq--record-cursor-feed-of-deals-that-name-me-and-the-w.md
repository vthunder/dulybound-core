---
# dulybound-record-dokq
title: 'Record: entries feed for deals that name me'
status: completed
type: task
priority: normal
created_at: 2026-12-18T19:12:25Z
updated_at: 2026-12-18T22:04:49Z
parent: dulybound-record-tj1d
---

`GET /v1/entries?after=<cursor>&wait=`: new entries in every deal that names the caller, in the log's order (docs/entries.md, Reading and writing). The wide feed is dropped: public entries replace it.

- [x] Feed endpoint, cursor by place in the log, long wait
- [x] record-client call
- [x] Tests, including two entries in the same second

## Summary of Changes

GET /v1/entries with a cursor by place in the log and a long wait; record-client's entries(). Feeds stop below any entry that is in the log but not yet in the store, so concurrent deals cannot make a reader skip one (tested with twelve deals side by side).
