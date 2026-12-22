# S00 acceptance

Codex, serving as the implementation reviewer, accepted S00 on 2026-12-15 UTC
after inspecting the reference methods, the harness, the lockfiles and the original
records and reproducing the build and capture. This records a maintainer-side
technical review by the implementation agent. No independent person signed off.

Plan revision 0.7 is pinned to `d744ca547e992fd0c7f8f520a189d96d1c37cc7d`.
The original submission used `44b187984074775fe7cc6bf07c13d25b5f769d6a`.
The reproduced harness is `3df16fc32f93e98ef374ae90be92e3b2db43359c`.
The test target was Linux x86_64 with SDK 10.0.405, runtime 10.0.16, Release
AnyCPU, locked NuGet assets and no Rust features. The [reproduction manifest](reproduction.json)
records tool inputs, assembly digests, culture, case-set digest, process IDs and
individual control results. Its SHA-256 is
`d4a0ede31a20afb5a13e0dbf0ea9cda7fb8da1590427fe46112e0dbf3147f92e`.

In each of two directories, `bash tools/reference/bootstrap.sh` built the pinned
projects and evaluated the full TTL case set in two fresh processes. All 576 plan
ledger blobs matched. Six upstream DLLs and the runner matched across directories.
Before this change, the embedded SourceLink map contained the absolute checkout
directory, so the two builds produced different binary digests even though all
outcomes matched. Disabling SourceLink and forcing the initial build to recompile
removed that variation. The first attempt with SourceLink disabled failed the
same-directory rebuild check because the initial build reused prior outputs.
Command logs for the two attempts remain outside Git. The original observation
package remains in the previous directory level.

Each reference invocation produced one typed result for every required ID
(24/24). Comparison used exact u32, text and exception assertions. Results were
stable over all four processes. The four comparator mutations failed on their
intended differences. The separate corrupted Net digest was rejected before
capture. The assembly audit reconciled all five referenced assembly identities
with the selected source outputs, server output copies and runner loads for
every process. The API checker passed against the pinned source with 287 pairs
and one fallback. Optional client source comparison and cross-host reproduction
remain unmeasured.

The [frozen synthetic expectations](ttl-expected.jsonl), SHA-256
`15947a45075f814465dc214849a0a0d871c56d3e911ea8091edb5c59882109e1`,
are the exact captured bytes. The paired results and source calls were inspected
before freezing. Both the four-control comparator and the project skill checker
passed with the same digest. Future candidate replay must read these expectations
without modifying them.

| Revision | Accepted answer and limit |
| --- | --- |
| Q001 r2 | Five output, reference, copy and loaded identities reconcile by SHA-256. The Net digest control failed before capture. The other four libraries load for identity audit only. |
| Q002 r2 | The surrounding-space decimal succeeds. The embedded-space compound input throws the reference format exception. The runner passes strings unchanged in en-US. |
| Q003 r2 | Explicit minutes and upper-case units both give 5400. Trailing digits in `1h30` give 3630 and the multi-unit value gives 788645. |
| Q004 r2 | Empty, unsupported-unit and negative strings produce `System.FormatException`. The replay category is invalid TTL format. Process and harness failures cannot supply this category. |
| Q005 r2 | The last u32 decimal yields 4294967295. The next decimal throws `System.FormatException`. |
| Q006 r2 | The unchecked reference library accumulates `4294967295s1s` to zero under the recorded build. Use explicit wrapping for arithmetic on valid unit terms in the zone-file compatibility parser so debug and release builds agree. Keep per-term representation checks and DNS cache or wire policies outside that arithmetic rule. S02 must verify multiplication and accumulation boundaries. |
| Q007 r2 | All ten texts match literally, including `0s`, `1h30s` and `7101w3d6h28m15s`. |

The [licence inventory](../licenses.json) and [build SBOM](../sbom.cdx.json)
matched in both reproductions. NuGet reported NU1903 for
`Microsoft.Bcl.Cryptography` 10.0.2 in the pinned server dependency graph.
The advisory lists 10.0.16 as fixed. The affected package was absent from all
four TTL process assembly inventories. This acceptance is limited to building
pinned source and capturing local synthetic TTL cases. The maintainer must
review a patched reference graph and rerun affected cases alongside the old
baseline before any later reference scenario would exercise that package.
[Microsoft advisory](https://github.com/advisories/GHSA-jhxf-6qff-p2jg)

There are no conflicting TTL observations or approved behavioral deviations.
Rust conformance, product behavior and decision coverage start in later slices.
S00 is reopened on changes to source, tools, comparison rules, seed bytes or
any evidence that contradicts a resolved answer. S01 can now build the Rust
workspace, reload the frozen cases offline and exercise the lifecycle and
observer gates.

## Later reproduction

The [22 December follow-up](../RUNNER-REPRODUCTION.md) records a repeatable
Runner DLL, a clean local recapture and a successful independent-host
[GitHub run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/51048077644)
at `13c741e`. This updates the cross-host evidence gap noted above without
changing the frozen TTL answers or the original acceptance scope. Independent
review and the pinned dependency advisory disposition remain open.
