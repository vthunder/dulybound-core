---
# dulybound-record-vizy
title: Paymaster on the record
status: scrapped
type: task
priority: normal
created_at: 2026-12-18T12:32:18Z
updated_at: 2026-12-18T19:12:25Z
parent: dulybound-record-6sh3
---

Replace ChainReader/Publisher use with record-client: act on the record's status (acknowledged or silent: charge and write paid; missed: write ended; ruled: charge per ruling), keep the money logic. Drop listing and attestation writes.

## Progress 2026-12-18

On branch `record` of browserid-pay (pushed, not on main; all workspace tests pass):
- [x] `crates/chain/src/record.rs`: the record behind the existing ChainReader/ChainWriter traits (entries shown as the objects the service reads; a write becomes a signed entry), chosen when the configured audience is an https address
- [x] `RECORD_TRUST` (log key, then countersigners, `;` between) is required outside dev
- [x] Asks for `record:write`; writes no listing and no attestations there
- [ ] Run it against record-dev in a test of its own (the JS stand-ins are tested; the Rust service is not yet)
- [ ] Order by place in the log wherever it still compares times of entries in one deal
- [ ] Staging: point the staging service at record-staging. Its identity needs a new grant for the record, which a person approves at the broker (Dan)
- [ ] Remove the SBO path once the move is done; then browserid-pay can pin the same browserid-ng rev as the record (today record-client brings a second copy of browserid-core)

## Reasons for Scrapping

Superseded 2026-12-18: Dan decided the services are written fresh on a new Rust SDK (docs/architecture.md), not moved from browserid-pay. The work done here stays on browserid-pay's branch `record` as a reference.
