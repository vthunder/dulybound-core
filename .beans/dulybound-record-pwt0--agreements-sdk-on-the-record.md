---
# dulybound-record-pwt0
title: Agreements SDK on the record
status: todo
type: task
created_at: 2026-12-18T12:32:18Z
updated_at: 2026-12-18T12:32:18Z
parent: dulybound-record-6sh3
---

Swap the chain layer of @browserid-ng/agreements for @dulybound/record: post() writes entries; reads come from GET /v1/deals/{id} (checked); status comes from the record, not dealClock/deriveObligations; scopes record:write; content to the store (also lifts the relay's 16 KiB delivery limit); drop landed/confirmed. Forum tools out. Then agreements-mcp.
