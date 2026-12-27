# S04 feed refresh observations

The [current report](decisions-d91aae8d.json) uses the [instrumented S03 daemon](../../s03/current-refresh-d91aae8d/build.json)
at `d91aae8d`. Two passes of the nine synthetic S04-LISTS-001 cases
reproduced the expected publication state, validator and branch counts.
All 18 raw profiles replayed against the five compiled conditions.
Four proposed pairs await independent review. The replay does not compare
the C# server or change S04 acceptance.

The [previous report](decisions-13a8b0b8.json) passed on the earlier
`45e0ce2d` candidate. Its executable predates the DNSSEC lifetime correction.
The verifier pins both that report and the [earlier capture](decisions-06127c1f.json)
separately from the current daemon.

See the [capture and replay commands](../policy-accf4b56/README.md).
Keep raw profiles, local logs and build directories outside Git.
