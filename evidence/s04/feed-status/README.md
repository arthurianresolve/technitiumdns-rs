# S04 feed refresh observations

The [current report](decisions-a7330b6f.json) uses the [instrumented S03 daemon](../../s03/current-refresh-a7330b6f/build.json)
at `a7330b6f`. Two passes of the nine synthetic S04-LISTS-001 cases
reproduced the expected publication state, validator and branch counts.
All 18 raw profiles replayed against the five compiled conditions.
Four proposed pairs await independent review. The replay does not compare
the C# server or change S04 acceptance.

The [previous report](decisions-d91aae8d.json) used the daemon before
the signature-expiry correction. The new executable and profile digests
differ. The nine outcomes and all branch counts matched in both passes.
The verifier pins the earlier reports separately and rejects their daemon
identities for the current run.

See the [capture and replay commands](../policy-accf4b56/README.md).
Keep raw profiles, local logs and build directories outside Git.
