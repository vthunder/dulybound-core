---
# dulybound-record-ck5a
title: 'Record: public entries and two-half bodies'
status: todo
type: feature
created_at: 2026-12-18T21:33:07Z
updated_at: 2026-12-18T21:33:07Z
parent: dulybound-record-tj1d
---

docs/entries.md 'Public entries, and two halves'; docs/data.md for what is public and why; docs/design.md for the version 2 line.

- [ ] Body with a public half and a salted hash of the private half; the private half sent with the entry and kept in the store
- [ ] Proposal always has a private half; deal id from the new body; a repeated id is refused
- [ ] Version 2 log line: plain SHA-256 of the signed entry
- [ ] `approved` carries the signed proposal and acceptance, `opened` the signed dispute; refused unless byte for byte the deal's own
- [ ] Public kinds marked; ruling and approved split into halves
- [ ] `value_band` ranges (lt1 … gte10k) and the log's check of them
- [ ] Notes stored with a 32-byte salt in front
- [ ] `GET /v1/public` feed and `/v1/public/{place}`, no sign-in
- [ ] Deleting an identity's public entries, all at once
- [ ] Verifier (Rust and @dulybound/record) checks a public entry from public data alone
