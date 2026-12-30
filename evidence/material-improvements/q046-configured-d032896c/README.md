# Q046 after ordered multi-peer persistence

Two fresh default-feature captures at
`d032896c944222c2e9fb08ea603b5e0da106cf1c` restore the configured-route
comparison after ordered multi-peer persistence changed the resolver module.
The [comparison](candidate-resource-comparison.json) matches **13 original
field mappings**, checks **25 candidate-only mappings**, rejects **63 candidate
controls**, and retains **14 original controls**. Original observations and
expected values remain unchanged. The strict current verifier passes.

The [build](build.json) records physical daemon and observer compilations on
locked offline Rust 1.99.1, with default features, unoptimized test profile,
debug information disabled and incremental compilation disabled. Dependencies
were reused. Source binding includes the persistence module and the offline
capture recipe; no projection, digest pin or source exception was widened.

The [executions](executions.json) identify two independent loopback-only
namespaces, two observer processes and twelve actual daemon processes. The
controller checked each test's child executable inode against the qualified
daemon image. Each capture covers 42 samples across native UDP/DoT, explicit
UDP/DoT, caller-deadline/rejoin and iterative root-to-leaf schedules: **84 total
lifecycle samples**. Both namespaces remained alive until both captures finished.
Raw logs, exact commands and executable images remain private.

The [first refresh](../q046-configured-c4799e07/README.md) remains frozen at
`c4799e07`. When ordered persistence arrived, the newly added source input
correctly rejected that pair at `persistent_cache.rs`. A diagnostic using the
old input list would have accepted the changed module. That negative control
grants no qualification credit and does not change any production guard.

The [cross-pair comparison](cross-pair.json) verifies the existing stable
lifecycle/ownership projection across all four captures, excluding only the
different producer commit and daemon digest in addition to the comparator's
existing treatment of sampled process totals and bounded release timing.
This establishes no performance claim or source equivalence; the new physical
executions provide the new source qualification.

The [DNSCrypt lifecycle pair](../dnscrypt-ownership-v2/README.md) was also rebuilt
and repeated on this merged runtime. It retains separate candidate-only
assertions and an explicit gap for original counter counterparts. Q046 and
S01 remain open for other ownership/residency scopes, structural coverage and
independent review.

```sh
python3 -B tools/reference/verify_q046_current.py
```
