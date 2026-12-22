---
# dulybound-record-68qo
title: The record log and the relay use CPU with almost no requests
status: completed
type: task
priority: normal
created_at: 2026-12-22T21:48:41Z
updated_at: 2026-12-22T23:18:18Z
---

On the hobby host (one core), 2026-12-22: record-log about 6%, relay about 5%, at some 100 and 30 requests in five minutes, which is up to half a second of CPU for each relay request. Find what costs it (checking each caller's presentation is the first suspect) and cut it.

## Found

Both are idle until a request comes; each signed request then costs 0.2 to 0.3 s of CPU, because every check looks each issuer up from nothing, several times over (DNSSEC proof, a new HTTPS client, its document). browserid-rp has `keep_issuers` now (browserid-ng 39f2c5b), and the record and the relay use it.

- [x] Measured on staging
- [x] In production (Dan, 2026-12-23)

## Summary of Changes

CPU per signed request in production: record 254 ms to 2 ms, relay 408 ms to 2 ms. The host is 3% busy with nothing being deployed (14% before this, 42% before the old apps were stopped).
