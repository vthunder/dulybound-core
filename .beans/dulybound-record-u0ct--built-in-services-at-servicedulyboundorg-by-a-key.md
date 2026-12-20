---
# dulybound-record-u0ct
title: Built-in services at <service>@dulybound.org, by a key registered with the hosted provider
status: completed
type: feature
priority: normal
created_at: 2026-12-20T11:32:32Z
updated_at: 2026-12-20T12:03:59Z
parent: dulybound-record-tj1d
---

Dan, 2026-12-20: the paymaster, the adjudicator and the manager are not users. Each gets an address at the site's own domain, hosted at browserid.me's provider, by the registered-key service accounts of browserid-ng-97xh. No services account, no approval links, nothing to renew by hand.

- [x] dulybound-sdk: identity::Service (keys kept in the data directory, certs fetched and renewed, its own grants); tests
- [x] dulybound-services: DULYBOUND_PROVIDER switches a service to it; the log prints the key to register; README
- [x] dulybound-app: the manager's certs come from the hosted provider when set, not from the app's own key
- [x] staging settings; the report's steps for Dan

## Summary of Changes

- browserid-ng 10f2597, ca1ba4f (bean 97xh): service entries on a hosted domain's roster, POST /idp/service_cert, the Users tab's 'Add a service', browserid-agent's service module.
- dulybound-sdk d5ef8c8: identity::Service. Keys in service-keys.json (0600); certs fetched at start, each day, and when the mint refuses; grants for the record and the relay signed by itself; no expiries.
- dulybound-services d0d1f7e, and the log change after it: DULYBOUND_PROVIDER makes the paymaster and the adjudicator hosted services; the log prints the key to register.
- dulybound-app 96fbea0, bd42a80: with DULYBOUND_PROVIDER the manager's certs come from the provider (same identity, same holder svc.dulybound-manager, so people's grants stay good); fetched at start and each day.
- Staging settings: DULYBOUND_IDENTITY and DULYBOUND_PROVIDER on paymaster-staging and adjudicator-staging; DULYBOUND_PROVIDER and DULYBOUND_PAYMASTER on dulybound-staging; the new addresses on dulybound-mcp-staging and index-staging.
- docs: architecture.md (Chosen while building), staging.md, overnight-report.md (the steps).

## Not run

Nothing on staging has fetched a cert this way yet: idp.browserid.me answers 404 until the broker is promoted (Dan's call), and then the domain must be hosted there and the three keys registered. The staging manager has no certs until then, so staging agents cannot act. Tested: the real provider against the agent library (browserid-ng), and the SDK and the app each against a stand-in provider.
