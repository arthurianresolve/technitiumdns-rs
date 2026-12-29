# Native source refresh at `c2d4fbab`

The [hosted workflow](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52473903059)
passed both capture phases on
`c2d4fbab36a1d0e9e64350d1b5b96823ce65f2aa` with Rust 1.99.1.
All 19 native schedules ran twice in isolated network namespaces and passed
their existing comparators. The separate signed phase passed the paired
unsolicited-ECS comparison and signed-negative validation, including ten
rejection controls. Runtime and tooling inputs remained unchanged during capture.

The [manifest](manifest.json) identifies the source, artifact and all 50
normalized JSON publications. The downloaded archive matched GitHub artifact
`18125860054` at SHA-256
`94266c3fb576defba57c420c2c6671ed055943ad723ccf02b0a13250a9e9e32b`.
Every decoded gzip publication matched the producer's per-file SHA-256.
Only normalized synthetic reports are retained here. Raw observations,
workflow logs and executables remain outside Git. Existing historical
publications and frozen original expectations were preserved.

## Local verification

At runtime-equivalent `c072e303`, all 19 native comparisons and the
unsolicited-ECS comparison passed again with current-source checks enabled.
The signed-negative comparator reconstructed the retained report from the
artifact's two independent runs and provenance, and rejected all ten controls.

With `tools/reference/requirements-verify.txt` installed, run from the root:

```sh
python3 -B tools/reference/verify_native_source_refresh.py
```

This verifies the pinned manifest, exact publication inventory and file
digests, repeats the 19 existing native comparators and unsolicited-ECS
comparator, checks the nine paired summaries, and validates signed-negative
provenance and results. For paired-summary comparisons, only the explicitly
checked relocation from `evidence/s05/` into this versioned directory is
normalized. Captured bytes and recorded source identities are unchanged.
Signed-negative rejection controls were rerun against the artifact inputs;
the normalized summary alone does not retain those two raw runs.

The local wrapper also rejected a changed manifest, an extra publication and
a changed publication digest in disposable copies. The nine signed-negative
comparator regressions passed. Migration-plan, API-plan and Q046 checks passed;
the API check used local contracts without an upstream source comparison.
Freshness still reports 28 of 29 registered campaigns requiring requalification.

## Reconciled follow-ups

The earlier [zero-cap readiness observation](../../material-improvements/ZERO-CAP-READINESS-5E86237F.md)
and [signed-negative peer-work failure](../../material-improvements/SIGNED-NEGATIVE-PEER-WORK-5E86237F.md)
remain historical observations. The producer now uses the supported zero-cap
schedule and the comparator selects the authenticated-DNSKEY-reuse contract
from the implementation's source ancestry. The new zero-cap pair passes both
independent captures, including the no-client and explicit-client cases.

The signed-negative profile is
`response-local-authenticated-dnskey-reuse-v1`. Client expectations are still
derived from the frozen original fixtures. Peer counts remain separate:

| Scenario | Technitium | Rust |
|---|---:|---:|
| NODATA | 8 | 8 |
| Bad denial | 8 | 10 |
| NXDOMAIN | 8 | 8 |
| Bad NXDOMAIN | 8 | 11 |
| Wrong NODATA bitmap | 8 | 8 |
| Wrong NXDOMAIN interval | 8 | 8 |

The two higher peer counts and intentional client-verdict differences remain
subject to [compatibility adjudication](../COMPATIBILITY-ADJUDICATION.md).
This refresh supports the stable IDs carried by the reports, including
`S05-ECS-001` and `S05-VALIDATION-002`. It grants no independent-review,
performance, MC/DC or slice-acceptance credit. It does not advance any
registered campaign baseline or replace the separate route/cache and
integrated S05/S06 requalification work.
