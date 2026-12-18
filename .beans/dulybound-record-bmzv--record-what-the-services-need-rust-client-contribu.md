---
# dulybound-record-bmzv
title: 'Record: what the services need (Rust client, contribution floor, operator feed)'
status: todo
type: task
created_at: 2026-12-18T12:32:18Z
updated_at: 2026-12-18T12:32:18Z
parent: dulybound-record-6sh3
---

- [ ] crates/record-client: sign an entry with a browserid identity, write, read and check a deal
- [ ] Deal::open enforces the contribution floor genesis enforced (amount >= 0.01 or percentage >= 0.01, fn=max)
- [ ] Operator-only feed of deals' public parts for the indexer (pending Dan)
