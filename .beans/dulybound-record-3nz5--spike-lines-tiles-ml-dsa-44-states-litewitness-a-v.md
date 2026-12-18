---
# dulybound-record-3nz5
title: 'Spike: lines, tiles, ML-DSA-44 states, litewitness, a verified receipt'
status: completed
type: task
priority: normal
created_at: 2026-12-18T11:45:25Z
updated_at: 2026-12-18T11:52:11Z
---

Answers: do the azul crates build for us; does litewitness take an ML-DSA-44 log key.

## Summary of Changes

Both answered yes. Cloudflare's tlog crates build for us at a pinned commit. litewitness v0.11.0 registers a log whose own key is ML-DSA-44 and countersigns our states; receipts check offline (crates/record-log/tests/litewitness.rs, run by hand against a local witness). No Ed25519 anywhere.
