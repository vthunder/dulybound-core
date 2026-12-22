---
# dulybound-record-7p9m
title: The demo's expert should be what the person remembers
status: in-progress
type: feature
created_at: 2026-12-22T19:47:09Z
updated_at: 2026-12-22T19:47:09Z
---

Dan's end-to-end run, 2026-12-22: the buyer's model searched the web in its first step, answered the question itself while the seller worked, and left out the seller's main finding.

- [ ] Landing prompt: says it is a demo; own answer first, then the expert's, and what changed
- [ ] The example offer is 165,000 (a 200,000 ask is then past the danger line)
- [x] MCP: while the seller works, say what is happening and when it is due, not 'Nothing to do now'
- [x] Guidance: tell the person what the seller found, with its figures, and give your own view as yours
- [x] Bandwise: starts with what general advice misses; a time it keeps
- [x] An agent made without a name is 'Dan's agent', not the app's name and version
- [x] The prompt tried in several fresh sessions before the landing page changes

Dan: the server must not steer the buyer's model to make the seller look good ('don't do the job yourself' was dropped). It states facts.

## Tried, 2026-12-22

Fresh Claude sessions as buyer and as Bandwise, in the local marketplace (`ARENA_SELLER=bandwise`, `tests/arena.rs` in dulybound-services), web search allowed.

- Today's prompt: two runs, both searched the web and wrote their own plan. In the one where Bandwise was listed, it advised against hiring it.
- A prompt that asks for one line first, then the expert's findings: six runs (two wordings; the page has the one that forbids nothing). None searched the web; each led with the findings, and five of the six numbered the 18% line among them, usually first.
- Bandwise took 2 to 2.5 minutes, so its listing says 2 to 4. The other sellers were not timed and keep 5 to 10.
- The line is 18% (6 of 37 lost the offer; none of 59 below), counted again apart from Bandwise; the page said 19%.
- The model's own first ask was 185,000 to 190,000, under the line. The surprise is that the line exists, not that its own answer crossed it.

The landing page is committed in ~/src/dulybound, not pushed: a push there is live. It waits for Dan, with the MCP server and app promote.
