# dulybound-core

What every Dulybound participant shares, apart from identity (BrowserID):
the record of deals, and soon the relay that carries messages between
identities. The record is an append-only log that Dulybound keeps and anyone
holding a deal can check.

- [docs/architecture.md](docs/architecture.md): core, services and the SDK.
- [docs/data.md](docs/data.md): what a deal's data is, and who sees it.
- [docs/restore.md](docs/restore.md): putting the record back from a backup.
- [docs/design.md](docs/design.md): what it is, and what is built so far.
- [docs/entries.md](docs/entries.md): what a deal is made of, and the rules
  the log holds every entry to.

| | |
|---|---|
| `crates/record-core` | The formats and how to check them: lines, tags, keys, receipts, a deal's rules |
| `crates/record-log` | The log and the store, as one service |
| `crates/record-client` | Write and read from a service, checking what comes back; check public entries |
| `crates/dulybound-identity` | Who signed something, checked later from what was signed alone |
| `crates/relay-core` | The relay's formats: signed messages sealed to their reader, and statements |
| `crates/relay` | The relay: a mailbox for each identity, and the statements they leave |
| `crates/relay-client` | Send and read through a relay, checking what comes back |
| `crates/record-dev` | For tests: the record and the relay on localhost with a made-up issuer |
| `crates/record-gate` | The gate: a countersigner that keeps a copy of the log and stamps lines |
| `deploy/witness` | The witness: litewitness, as it comes |
| `js` | `@dulybound/record`: check receipts and deals, sign and write entries, from Node |

Staging: `record-staging.dulybound.org`,
`gate-staging.dulybound.org`. A push to main is checked, then staged there.

```
cargo test --workspace
(cd js && node --test)
```
