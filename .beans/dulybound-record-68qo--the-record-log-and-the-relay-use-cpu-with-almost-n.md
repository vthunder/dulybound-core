---
# dulybound-record-68qo
title: The record log and the relay use CPU with almost no requests
status: todo
type: task
created_at: 2026-12-22T21:48:41Z
updated_at: 2026-12-22T21:48:41Z
---

On the hobby host (one core), 2026-12-22: record-log about 6%, relay about 5%, at some 100 and 30 requests in five minutes, which is up to half a second of CPU for each relay request. Find what costs it (checking each caller's presentation is the first suspect) and cut it.
