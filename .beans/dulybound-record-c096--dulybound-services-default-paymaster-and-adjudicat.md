---
# dulybound-record-c096
title: 'dulybound-services: default paymaster and adjudicator (new repo)'
status: in-progress
type: task
priority: normal
created_at: 2026-12-18T19:12:25Z
updated_at: 2026-12-19T11:23:42Z
parent: dulybound-record-tj1d
---

- [x] Paymaster on test money: approval request, approved, paid, silence, failed/unpaid/settled, holds
- [x] The paymaster's pages (open question 3)
- [ ] Card payments. BLOCKED: needs a card processor's test account and key
- [x] Adjudicator: opened, sealed material, ruling
- [ ] Staging apps; Dan approves each identity's grants once

2026-12-18: the paymaster approves from a hook on acceptance (or writes declined), writes silence and charges only after the log takes it, keeps a per-person ceiling on its own pages. Service identities are held by the service itself (grantor: self).

2026-12-19: built and tested in vthunder/dulybound-services (private), CI green. The paymaster is on staging and waits for a person to approve its identity (link in its log). BLOCKED on Dan: that approval; an Anthropic API key for adjudicator-staging, which does not start without one.

2026-12-19: one account runs both services. Each has an address of its own under it (services+paymaster, services+adjudicator on staging), approved by the account and acting as itself. Needed: browserid-ng 2268115 (the approval page and the ownership check refused it), the app certifying handle+name for the broker's window (dulybound-app 24a90a1), the SDK asking for it and refusing any other approval (dulybound-sdk e9029dd). Staged; the paymaster's request is at the staging broker, waiting for Dan.
