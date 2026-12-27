# VM108 mixed-TTL replay at `608c18b5`

Repeat the [fixed VM108 plan](../VM108-CACHE-QUALIFICATION-PLAN.md) for
`S15-IO-001` and `S05-NATIVE-EXPIRED-EVICTION` after the resource reporting
change. Replace only the earlier candidate with the default-feature release
daemon from the [integrated forwarding build](../../s05/integrated-forwarder-608c18b5/build.json).
Use the retained baseline at `825426c5` from the [first run](../vm108-cache-qualification/plan.json).
Both are independently built, locked offline Rust 1.99.1 release binaries.
Bind the baseline build log and the candidate Cargo compiler messages to
their earlier records. The candidate build emitted JSON compiler messages.
The collector records the equivalent build command without the output format.

Use the collector from `3f2a15e4`, four fresh processes in baseline,
candidate, candidate, baseline order and 256 cycles each. Use CPU 7 in one
new loopback namespace with no additional warm-up. Check two ID-wrap
batches per binary separately before measurement. Retain the premeasurement
plan, every cycle, five-second background samples and all failures. Run
no other builds or tests in this task during the timed comparison.

Expect one baseline hot refetch per cycle and zero candidate refetches,
with all 544 DNS replies per cycle verified. Record elapsed time, process
CPU, RSS range, peak resident memory and the median of each process's 256
churn p99 samples. Summarize the two observations per role descriptively.
There is no agreed performance margin, production load or Q042 service
limit. Independent review and S15 acceptance remain open.

## Repeat after the resource check failed

The first four-process attempt completed all DNS exchanges, but the final
baseline process reported a terminal VmHWM of 12,020 KiB below its largest
sampled VmRSS of 12,156 KiB. Preserve the failed attempt and repeat the
entire sequence, including both ID-wrap batches per release. Apply the
same acceptance checks to the independent repeat. Do not combine attempts.
