---
# dulybound-record-3nqx
title: 'Record: declined, silence and the approval window'
status: completed
type: task
priority: normal
created_at: 2026-12-18T21:33:07Z
updated_at: 2026-12-18T21:56:32Z
parent: dulybound-record-tj1d
---

docs/entries.md: 'Not approved' and 'Silence'.

- [x] `declined` by the paymaster ends the deal
- [x] An acceptance not approved within one hour ends the deal; a late `approved` is refused
- [x] `silence` by the paymaster: taken only 5 minutes past the review deadline and with no dispute stamped before it
- [x] `paid` only after an acknowledgement, a silence or a ruling
- [x] Rules tests in record-core

## Summary of Changes

Deal rules in record-core: declined, silence, the hour to approve, paid and failed only after acknowledgement, silence or ruling. A stamped dispute also stops ended. record-dev can move its clock forward (/dev/advance), so deadline tests need not wait.
