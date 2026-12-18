---
# dulybound-record-bmzv
title: 'Record: what the services need (Rust client, contribution floor, operator feed)'
status: in-progress
type: task
priority: normal
created_at: 2026-12-18T12:32:18Z
updated_at: 2026-12-18T12:38:43Z
parent: dulybound-record-6sh3
---

- [x] crates/record-client: sign an entry with a browserid identity, write, read and check a deal
- [x] Deal::open enforces the contribution floor genesis enforced (amount >= 0.01 and percentage >= 0.01, fn=max)
- [ ] Operator-only feed of deals' public parts for the indexer (pending Dan)
