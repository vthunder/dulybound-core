---
# dulybound-record-c096
title: 'dulybound-services: default paymaster and adjudicator (new repo)'
status: in-progress
type: task
priority: normal
created_at: 2026-12-18T19:12:25Z
updated_at: 2026-12-18T22:23:50Z
parent: dulybound-record-tj1d
---

- [ ] Paymaster on test money: approval request, approved, paid, silence, failed/unpaid/settled, holds
- [ ] Paymaster with Stripe, and its pages (open question 3)
- [ ] Adjudicator: opened, sealed material, ruling
- [ ] Staging apps; Dan approves each identity's grants once

2026-12-18: the paymaster approves from a hook on acceptance (or writes declined), writes silence and charges only after the log takes it, keeps a per-person ceiling on its own pages. Service identities are held by the service itself (grantor: self).
