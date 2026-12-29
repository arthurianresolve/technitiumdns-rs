# S04 feed refresh observations

The [current report](decisions-c1ee97d7.json) uses the [instrumented S03 daemon](../../s03/current-refresh-c1ee97d7/build.json)
at `c1ee97d7`. Two passes of the nine synthetic S04-LISTS-001 cases
reproduced the expected publication state, validator and branch counts.
All 18 raw profiles replayed against the five compiled conditions.
Four proposed pairs await independent review. The replay does not compare
the C# server or change S04 acceptance.

The [previous report](decisions-2cb17e64.json) and the
[earlier replay](decisions-a7330b6f.json) retain their build identities.
The checker verifies the current feed observations alongside 32 policy
profiles. Keep these profiles separate when counting decisions.

See the [capture and replay commands](../policy-accf4b56/README.md).
Keep raw profiles, local logs and build directories outside Git.
