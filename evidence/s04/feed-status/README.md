# S04 feed refresh observations

<!-- replay status -->

- Selected [S04 policy feed](decisions-5963cd6d.json) from `5963cd6d`.
- [Replay at `c0a58dcd`](../../material-improvements/replay-c0a58dcd.json) recorded `s04-policy-feed` as **failed**.

<!-- end replay status -->

The selected daemon profile was recaptured and replayed against the current
runtime inventory at `5963cd6d`; the focused S04 policy verifier passes.

The current [`5963cd6d` report](decisions-5963cd6d.json) uses the
[instrumented S03 daemon](../../s03/current-refresh-b882dd79/build.json), whose
runtime inputs match the current checkout. Two passes of the nine synthetic
S04-LISTS-001 cases reproduced the expected publication state, validator and
branch counts. All 18 profiles replayed against the five compiled conditions.
Four candidate pairs remain pending independent review; the byte-limit guard
still has no observed true outcome. Raw profiles are retained in the ignored
local archive `.reference/s04-feed-current-5963cd6d.tar.gz`. Its current
temporary expansion is `/tmp/s04-feed-current-5963cd6d-expanded`; the archive
is the retained copy if that temporary directory is removed.

Earlier reports retain their build identities:
[`44e29645`](decisions-44e29645.json),
[`b142287c`](decisions-b142287c.json),
[`83de0832`](decisions-83de0832.json),
[`c1ee97d7`](decisions-c1ee97d7.json),
[`2cb17e64`](decisions-2cb17e64.json) and
[`a7330b6f`](decisions-a7330b6f.json).
The checker verifies the current feed observations alongside 32 policy profiles.
Keep these profiles separate when counting decisions.

See the [capture and replay commands](../policy-accf4b56/README.md).
Keep raw profiles, local logs and build directories outside Git.
