---
# dulybound-record-or88
title: Deploys to staging and production are fast
status: completed
type: feature
priority: high
created_at: 2026-12-22T20:36:20Z
updated_at: 2026-12-23T00:48:24Z
---

Dan, 2026-12-22: a handful of small changes took almost an hour to get out. After the 7p9m promote.

- [x] Time each stage of a deploy per repo: checks, image build, host pull, release, restart
- [x] dulybound-services deploys as the other repos do: CI pushes the image, the host pulls it, staging on push, production by a promote (its package is private: the host needs a way to read it)
- [x] Cut what is slow, longest first
- [x] Time a small change again, push to staging and staging to production

Known: about half an hour of that hour was the services image (52 MB) going up from the Mac at about 59 KB/s, once stopped and restarted by mistake.

## Measured, 2026-12-22

- App: checks 1:40, then stage 2:35, of which the host 2:10 to 2:30; about 5 min in all. Promote 2:45, the host 2:30.
- Core: checks up to 4 min; then four apps one after another, 2:20 to 5:30 each, whether changed or not.
- Services: tests 4:45, THEN the image 3:10, then by hand from the Mac, three apps.
- The host's own work for one deploy, with the image already pulled: git steps 25 s, start and health check 30 s, nginx written twice 20 s, after-deploy hooks 25 s.

## Changed

- Services: tests and images side by side; dependencies optimised in tests (payments 40 s to 3, disputes 48 to 3, mcp 146 to 51); one image per service, and only what changed is deployed (an MCP-only change leaves the other two programs byte-identical, checked).
- Core: an app whose image did not change is not deployed again.

## Results, 2026-12-22

- Core, a push that changes no app: 4 apps at 25 s each, about 3 min in all (was over 10).
- Services: checks and images 3:10 (was 8 min), and the host pulls the private image itself with the login it has: 2:12 for one app, no upload.
- Left: Dan authorizes keys/dokku/dulybound-services-ci.pub on the hobby host (root takes only the ML-DSA laptop-admin key); then set the repo variable DOKKU_HOST=100.86.117.108, which switches CI's deploys on. Then the host's own 2 min per deploy (one core): measure its load as root.

## 2026-12-22, later

- The key is authorized and DOKKU_HOST set: the first automatic staging deploy went through (2:05 per app). Production has no :production tags yet: the first promote sets them.
- The host (one core, 1 GB): 42% busy with nothing being deployed, 94% during a deploy, which is therefore CPU-bound. Idle users: the two sbo-daemons 23% together, record-log 7%, relay 3%.
- Next, Dan's choice: a second core; and find why the sbo-daemons, record-log and the relay use CPU when nothing happens.

- sbo-daemon, mingo, da-staging and mingo-staging stopped at Dan's word: the host idles at 14% (was 42%); a rebuild of one app took 95 s (a deploy with its pull was 125 to 132 s).

- dulybound-services promoted through its own pipeline: 5:46 for all three; `:production` tags set.
- dulybound-index has the same pipeline (tests and image green). Secrets and DOKKU_HOST set: its first automatic staging deploy went through. Production has no :production tag until its first promote.
- index, relay (browserid-pay) and 1b-signup stopped too; the seven stopped apps' data deleted; browserid-pay's workflows disabled.

- 2026-12-23: 68qo done, the host idles at 3%. A deploy to production by hand, pull included: 95 s each (record, relay).

## Summary of Changes

2026-12-23, warm caches, from the push:

- Tests: services 172 s -> 72 s (each test its own process, `test.sh`), app 102 -> 42, index 63 -> 28, core 81 -> 34. No debug info in CI; the crypto optimised in the app and core as in the others.
- Dokku asks `/healthz` (`app.json` in every image but the witness) instead of waiting 10 s. Core's three are on staging only; production gets them with its next deploy.
- Comparing images: 17 s -> about 2 s. Tests, docs and workflows no longer rebuild the images of services and index.
- browserid-ng: the browser tests in six shards; checks 3:24 when the broker is not recompiled. A change to the broker was not timed.
- A small code change to staging: index 4:01; services 7:59 with all three services changed. To production: index 2:10, app 2:03, services 4:51 for three.
- What is left is Dokku: 75 to 95 s for each app, nearly all of it its own scripts on one core.

Dan's choice: a second core; destroying the seven stopped apps (about 3 s a deploy); removing the 296 old images no container uses (6 GB; up to 7 s a deploy, not measured).
