# Excluded VM108 measurement

Case: `S15-IO-001`. This complete four-process attempt was produced at
`830ca55d` against the immutable default-feature release built at `e36353e1`.
It used the retained `825426c5` baseline, 256 cycles per process, CPU 7 and
baseline/candidate/candidate/baseline order. All 557,056 replies, per-cycle peer
counts, paired RSS/high-water samples, four ID-wrap controls and the original
premeasurement plan passed their structural checks. Candidate build identity
matches `../../s05/integrated-forwarder-68dc24e0/build.json`, including the
compiler JSON digest. The unchanged workload matches the preceding paired run.

**Exclude this attempt from performance qualification.** Focused verification
tests for this task ran while the timed workload was still active. The
[existing plan](../vm108-cache-a7330b6f/REPLAY-PLAN.md) prohibits other task builds
or tests during measurement. Load sampling does not cure that violation. The
later merge of Q046 ownership tests and resource Rustdoc also changed the full
crate tree, so this report cannot qualify current runtime source.

The synthetic plan, report and controls are retained here with their original
producer and build identities; [checksums](sha256.json) bind their bytes. No
measurements were rewritten. This excluded cohort is not selected by the
current-runtime verifier and supplies no latency, throughput, memory-superiority
or acceptance claim. Raw files and immutable images remain local under
`.reference/current-vm108-qualified`.

An earlier complete attempt in `.reference/current-vm108` is separately excluded:
it supplied a candidate source alias and stderr log instead of the exact build
source and compiler JSON. Its metadata was not repaired or reused. A qualifying
rerun requires a stable current build and the complete original schedule with
no other builds or tests from this task during timing.
