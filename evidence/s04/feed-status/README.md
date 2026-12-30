# S04 feed refresh observations

<!-- replay status -->

- Selected [S04 policy feed](decisions-44e29645.json) from `44e29645`.
- [Replay at `47efc68f`](../../material-improvements/replay-47efc68f.json) recorded `s04-policy-feed` as **passed**.

<!-- end replay status -->

The [`b142287c` report](decisions-b142287c.json) uses the
[instrumented S03 daemon](../../s03/current-refresh-b142287c/build.json).
Two passes of the nine synthetic S04-LISTS-001 cases
reproduced the expected publication state, validator and branch counts.
All 18 raw profiles replayed against the five compiled conditions.
Four proposed pairs await independent review. The replay does not compare
the C# server or change S04 acceptance.

Earlier reports retain their build identities at [`83de0832`](decisions-83de0832.json),
[`c1ee97d7`](decisions-c1ee97d7.json),
[`2cb17e64`](decisions-2cb17e64.json) and [`a7330b6f`](decisions-a7330b6f.json).
The checker verifies the current feed observations alongside 32 policy
profiles. Keep these profiles separate when counting decisions.

See the [capture and replay commands](../policy-accf4b56/README.md).
Keep raw profiles, local logs and build directories outside Git.
