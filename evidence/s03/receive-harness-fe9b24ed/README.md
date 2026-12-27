# Historical UDP receive and truncation harness

At producer `fe9b24ed`, two freshly compiled optimized nightly harnesses
repeat wildcard, concrete and oversized-packet cases twice each. All twelve
processes run in fresh user/network namespaces with only loopback and no
external routes. The two candidate condition pairs reproduce in both builds.
Each build rejects all seven negative controls; both raw audits reconstruct
the measured binary, build stream, namespace witnesses, application output
and raw profiles.

The [first](a.json) and [second](b.json) reports bind the full runtime, collector,
original harness, workspace lockfile and declared module-path overlay. Cargo
must report a fresh harness compilation. The original source is copied into
each capture directory with only its module path rebound to the pinned
adapter. No production source is modified. Both binaries, all twelve profile
hashes and all twelve process identities are distinct. The measured runtime
includes dev through `67c47cd1`, merged at `778e2c6f`.

The actual receive and packet-truncation conditions are at
`udp_destination.rs:52:12` and `121:16`. Run
`python3 -B tools/reference/verify_s03_receive_harness.py`. The follow-up
verifier requires current qualification before checking the earlier
receive-harness report against its publication commit `7ece6e79`. The older
report, source hashes and condition locations remain unchanged. Other
transport scopes retain their independent guards.

Ten receive-harness tests pass, including source/runtime drift, build reuse,
profile reuse, unisolated execution, scope inflation and source-bound archive
controls. An earlier second collection timed out during a toolchain metadata
lookup. Two preliminary collections then exposed Cargo reusing an existing
binary; they are excluded from the fresh-build claim. Their logs and partial
artifacts remain outside Git. The corrected collector produced the reports
above without changing case expectations or production behavior.

This group remains bound to its recorded runtime. Current-source qualification
is in [receive-harness-18046747](../receive-harness-18046747/README.md).

The combined receive, archived-follow-up, checker, fixture and freshness suite
passes 53 tests. Its archived fixture now checks out only the pinned source
and required S00–S04/S15 evidence, preserving Git object identity without
materializing unrelated resolver captures. A setup failure in the earlier
full-checkout helper and an incomplete sparse-setup attempt remain excluded
from pass claims.

This is harness evidence with pending independent review. There is no daemon
release credit, accepted MC/DC pair, complete denominator, coverage percentage
or S03 acceptance. The other campaigns measured before the ingress merge still
require current-runtime qualification.
