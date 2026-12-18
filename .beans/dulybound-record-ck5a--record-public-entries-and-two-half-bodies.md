---
# dulybound-record-ck5a
title: 'Record: public entries and two-half bodies'
status: completed
type: feature
priority: normal
created_at: 2026-12-18T21:33:07Z
updated_at: 2026-12-18T22:04:25Z
parent: dulybound-record-tj1d
---

docs/entries.md 'Public entries, and two halves'; docs/data.md for what is public and why; docs/design.md for the version 2 line.

- [x] Body with a public half and a salted hash of the private half; the private half sent with the entry and kept in the store
- [x] Proposal always has a private half; deal id from the new body; a repeated id is refused
- [x] Version 2 log line: plain SHA-256 of the signed entry
- [x] `approved` carries the signed proposal and acceptance, `opened` the signed dispute; refused unless byte for byte the deal's own
- [x] Public kinds marked; ruling and approved split into halves
- [x] `value_band` ranges (lt1 … gte10k) and the log's check of them
- [x] Notes stored with a 32-byte salt in front
- [x] `GET /v1/public` feed and `/v1/public/{place}`, no sign-in
- [x] Deleting an identity's public entries, all at once
- [x] Verifier (Rust and @dulybound/record) checks a public entry from public data alone

## Summary of Changes

Two-half bodies, carried party entries, public lines (kind 3), value_band checked against a price in the proposal's private half, GET /v1/public and /v1/public/{place}, POST /v1/retired. New crate dulybound-identity checks who signed something after the fact; record-client's witness() and checkPublic in js check a public entry back to both parties' people.

Found on the way: a signed entry holds a live presentation, which its readers could have used to read the writer's other deals. The record now refuses reads with one (spent_presentation).
