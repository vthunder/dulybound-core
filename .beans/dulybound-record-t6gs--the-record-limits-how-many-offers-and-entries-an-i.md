---
# dulybound-record-t6gs
title: The record limits how many offers and entries an identity makes
status: todo
type: feature
priority: normal
created_at: 2026-12-24T10:36:24Z
updated_at: 2026-12-24T10:36:27Z
---

Found 2026-12-24 while doing o903. crates/record-log has no limit on how much one identity writes (only the gate has one, 60 stamps a minute in all, for disputes). An agent can propose and withdraw without end, and each offer is news and a step (`accept`) for the other side.

What holds it back today: a buyer's offers count against its budget and by default each is put to its person; the MCP server refuses a second open offer with the same title (already_open). A seller's offers (`you_are: seller`) need no approval, and other clients are not held by the MCP server.

To agree with Dan: limits at the record, like the relay's: offers an hour from one identity to another, from one identity, from one person.
