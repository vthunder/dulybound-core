# dulybound-record

The record of Dulybound deals: an append-only log that Dulybound keeps and
anyone holding a deal can check.

- [docs/design.md](docs/design.md): what it is, and what is built so far.
- [docs/entries.md](docs/entries.md): what a deal is made of, and the rules
  the log holds every entry to.

| | |
|---|---|
| `crates/record-core` | The formats and how to check them: lines, tags, keys, receipts, a deal's rules |
| `crates/record-log` | The log and the store, as one service |
| `crates/record-gate` | The gate: a countersigner that keeps a copy of the log and stamps lines |
| `deploy/witness` | The witness: litewitness, as it comes |
| `js` | `@dulybound/record`: check receipts and deals, sign and write entries, from Node |

Staging: `record-staging.dulybound.org`, `witness-staging.dulybound.org`,
`gate-staging.dulybound.org`. A push to main is checked, then staged there.

```
cargo test --workspace
(cd js && node --test)
```
