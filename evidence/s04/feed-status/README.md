# S04 feed refresh observations

<!-- replay status -->

- Selected [S04 policy feed](decisions-7f24811a.json) from `7f24811a`.
- The [two-pass current-source replay](decisions-7f24811a.json) passed its 18 feed profiles against the retained `281598fe` instrumented daemon. The daemon source matches current runtime; the capture remains a candidate with zero accepted pairs and no coverage percentage.

<!-- end replay status -->

The earlier `5963cd6d` report remains archived and is pinned to the instrumented
S03 daemon at `b882dd79`. The current report uses the exact daemon digest in the
selected `281598fe` S03 inventory, which is runtime-equivalent to the current
candidate. Two independent passes of nine synthetic S04-LISTS-001 cases
reproduced the expected publication state, validator and branch counts. Four
candidate pairs remain pending independent review; the byte-limit guard still
has no observed true outcome. Raw profiles and logs remain in the ignored local
directory `.reference/s04-feed-evidence-7f24811a`.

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
