---
# dulybound-record-dokq
title: 'Record: entries feed for deals that name me'
status: todo
type: task
priority: normal
created_at: 2026-12-18T19:12:25Z
updated_at: 2026-12-18T21:33:07Z
parent: dulybound-record-tj1d
---

`GET /v1/entries?after=<cursor>&wait=`: new entries in every deal that names the caller, in the log's order (docs/entries.md, Reading and writing). The wide feed is dropped: public entries replace it.

- [ ] Feed endpoint, cursor by place in the log, long wait
- [ ] record-client call
- [ ] Tests, including two entries in the same second
