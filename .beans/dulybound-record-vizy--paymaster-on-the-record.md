---
# dulybound-record-vizy
title: Paymaster on the record
status: todo
type: task
created_at: 2026-12-18T12:32:18Z
updated_at: 2026-12-18T12:32:18Z
parent: dulybound-record-6sh3
---

Replace ChainReader/Publisher use with record-client: act on the record's status (acknowledged or silent: charge and write paid; missed: write ended; ruled: charge per ruling), keep the money logic. Drop listing and attestation writes.
