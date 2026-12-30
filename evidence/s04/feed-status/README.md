# S04 feed refresh observations

See the [report index](../../README.md#selected-reports) for the selected
feed replay and the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for its applicability. The [report at `83de0832`](decisions-83de0832.json)
uses the [instrumented S03 daemon](../../s03/current-refresh-83de0832/build.json).
Two passes of the nine synthetic S04-LISTS-001 cases
reproduced the expected publication state, validator and branch counts.
All 18 raw profiles replayed against the five compiled conditions.
Four proposed pairs await independent review. The replay does not compare
the C# server or change S04 acceptance.

Earlier reports retain their build identities at [`c1ee97d7`](decisions-c1ee97d7.json),
[`2cb17e64`](decisions-2cb17e64.json) and [`a7330b6f`](decisions-a7330b6f.json).
The checker verifies the current feed observations alongside 32 policy
profiles. Keep these profiles separate when counting decisions.

See the [capture and replay commands](../policy-accf4b56/README.md).
Keep raw profiles, local logs and build directories outside Git.
