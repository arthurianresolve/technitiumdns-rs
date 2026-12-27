# Requalification checkpoint

## Q046 ownership merge and resource Rustdoc

The candidate now includes remote `c9143453`, whose Q046 ownership tests change
the full Rust crate tree. Resource API doc comments also change that source
identity. Runtime-bound qualifications must be repeated for the merged tree;
the passing totals below describe their recorded earlier revisions. No report
or producer identity has been relabelled to satisfy a current-source guard.

The [denial/lifetime tranche](../s05/denial-corpus-68dc24e0/README.md) passed all
three verifiers before the merge. Refreshed authority and denial handoffs at
`94f86e40` passed their verifiers, with 212 and 52 fresh processes respectively.
The 26 focused denial/lifetime tests and 48 handoff tests passed. Denial handoff
still reports four behavior differences, eight scope gaps and zero newly
accepted IDs. Its passing verifier does not close those findings.

The complete [new VM108 attempt](../s15/vm108-cache-68dc24e0-excluded/EXCLUDED.md)
matched all 557,056 replies and retained its original plan and builds. It is
excluded from performance qualification because task verification tests
overlapped the timed run. The earlier attempt with incorrect build provenance
also remains excluded. A new complete comparison needs the stable current
runtime and the original measurement conditions.

Rustdoc now explains monitor lifetimes, overlapping accounting domains,
unavailable samples and the limits of quiescence. Locked offline Rust 1.99.1
documentation for the resolver and transport crates passed with
`RUSTDOCFLAGS='-D warnings'`; workspace formatting and whitespace checks passed.
These are documentation checks, not fresh runtime or coverage qualifications.

## Earlier qualified cohort

The Q046 regression (`68dc24e0`) changed the full Rust source tree and required
fresh runtime-bound evidence. Current synthetic report archives and qualifier
pins retain prior archives separately; historical producer identities were not
relabelled. The current optimized S03 cohort was built at `e36353e1`.

The quiescence-copy campaign was produced at `791de32c` and passed 48 fresh
ordinary/instrumented processes. Its executable-specific record IDs, negative
controls and coverage limits are documented in
[the reconciliation record](../s03/current-refresh-68dc24e0/QUIESCENCE-COPIES.md).
The producer and verifier document the distinct copies, source bindings,
shutdown/report counts and lack of accepted MC/DC credit.

[Integrated-forwarder requalification](../s05/integrated-forwarder-68dc24e0/README.md)
now passes completely: five distinct executable roles, 94 local authority
controls, 512 signed ECS replies, 256 cache selections, 16 denial publications
and 57 release integration tests. Both ordinary explicit-forwarder repetitions
match the frozen functional outcomes. No host timing/RSS field qualifies a
performance claim.

[Five signed cache campaigns](../s05/cache-signed-68dc24e0/README.md) were fully
recaptured at `c15e7385`: 776 fresh resolver daemons plus the separate iterative
and DNSCrypt startup-admission controls. [Default-feature cache and UDP reuse](../s05/cache-default-68dc24e0/README.md)
added 80 fresh daemons. Normalizers and exporters reproduced and audited the
published bytes. The rejection suites cover wrong features, changed compiled
roles, reused artifacts, missing observations and incorrect cache selections.

The merged candidate `fb8e0476` includes remote `f2a3d5e6` and the new
[pinned-original resource telemetry](original-resource-reporting/README.md).
That remote changed evidence, tools and plans; its complete Rust runtime tree
matches these current builds. The paired Q046 field mapping and both lifecycle
comparisons are now recorded in
[candidate-resource-comparison.json](candidate-resource-comparison.json).
The scoped native repeat-query decision remains pending independent review;
candidate ownership checks are recorded in [the Q046 follow-up](q046-ownership-follow-up.md), including explicit-peer disconnect/rejoin. Independent review, unmeasured owners and S01 acceptance remain open.

The [latest registered verification record](campaign-verification-3b52ea51.json)
at `3b52ea51` has **22 of 23 campaign checks passing**, including the new S04
policy/feed checker. The [preceding record](current-campaign-verification.json)
retains its own tested revision. The separately registered followup campaign
remains open; its audit at `fb8e0476` ran all 42 S05 checks: **9 passed,
33 rejected stale runtime source bindings**. VM108 is the first remaining
followup. These require genuine fresh capture, not source relabelling. The
broader followup checker is now registered separately, so a scoped campaign
pass cannot conceal those failures. The full evidence gate retains its own
requirements and stopping point.

The first complete-gate rerun exposed an additional stale S04 CNAME dependency
and feed executable. [S04 reconciliation](../s04/policy-68dc24e0/README.md) now
passes: a new CNAME MSRV/instrumented run, exact unchanged inputs for the other
three policy reports, and 18 fresh feed cases tied to the current compiled
inventory. Historical producer identities and rejected condition paths remain
explicit. The next complete-gate rerun advanced to a stale native ECS zero-cap pool-source
binding. Two fresh current-source passes then matched the unchanged no-client
and explicit-client routes in four distinct daemons; their new synthetic wire
projections and pair metadata are separately pinned. Earlier observations keep
their historical scope. The complete evidence gate has not yet passed.

The VM108 attempts described above supersede the earlier in-progress status.
Neither supplies a current performance qualification; the remaining followups
still require their own complete captures and source-bound checks.

This checkpoint does not close S05/S06 acceptance, independent review, pending
deviations or complete decision coverage. RFC 8198 aggressive synthesis remains
disabled. The workspace test environment correction and its successful locked
MSRV test, build and Clippy evidence are recorded in
[TEST-ENVIRONMENT.md](TEST-ENVIRONMENT.md).
