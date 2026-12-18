---
# dulybound-record-6sh3
title: Move Dulybound onto the record
status: scrapped
type: epic
priority: normal
created_at: 2026-12-18T12:32:08Z
updated_at: 2026-12-18T19:12:25Z
---

Everything that reads or writes deals on SBO today moves to the record (dulybound-record). SBO and Mingo work is frozen (Dan, 2026-12-18). No data is migrated: fresh databases.

Map of today's SBO touchpoints, 2026-12-18 (browserid-pay 1c72475, dulybound-app 49af3e0):
- Rust boundary: crates/chain ChainReader/ChainWriter (daemon.rs:59,74), path readers in agreement.rs. Paymaster ~20 read sites + Publisher trait; judge ~17 + Actor trait; indexer has its own Chain trait and re-derives deal state (index.rs walk_clock).
- JS boundary: the SDK's chain object {get,list,now,submit} and post() (agreements.mjs:345); reads through #readProposal/#entryBy/#evidenceOf/#entries.
- Dulybound app reads the indexer (~26 sites), the paymaster, and the daemon only for a pending deal; never writes.
- e2e runner reads its timeline from the indexer.

Things on SBO that are not deals and need a new home:
- Provider listings (/providers/paymasters|adjudicators): origin and sealing key. Proposed: each provider's own /.well-known document (already cross-checked by the SDK), with Dulybound's directory for discovery.
- /sys/contribution and the contribution floor: proposed: the record enforces the floor on proposals; the suggested amount is Dulybound configuration.
- Attestations (settled, debt, ruled) feeding reputation: proposed: none; the indexer derives reputation from the deals' entries, which now say all of it (ended, paid, failed, unpaid, ruling).
- Everyone's deals (recent feed, stats, directory): the record's store is private. Proposed: an operator-only feed of what was public on SBO (parties, services, schedule, entry kinds and times), for Dulybound's indexer. NEEDS DAN: is that feed acceptable?
- Forum: out, to be built separately later (Dan).

SBO notions that go away: blocks and positions, landed/confirmed/preconfirmed, submission ids, evidence refresh, the sbo+raw audience, path scopes (now record:write / record:read), seconds (now milliseconds), and every client's own copy of the deal clock (the record computes status).

## Reasons for Scrapping

Superseded 2026-12-18: Dan decided the services are written fresh on a new Rust SDK (docs/architecture.md), not moved from browserid-pay. The work done here stays on browserid-pay's branch `record` as a reference. The speed run moves to the new epic.
