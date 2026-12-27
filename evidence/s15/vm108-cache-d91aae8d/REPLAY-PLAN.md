# VM108 mixed-TTL replay at `d91aae8d`

Repeat the [fixed VM108 plan](../VM108-CACHE-QUALIFICATION-PLAN.md) for
`S15-IO-001` and `S05-NATIVE-EXPIRED-EVICTION` after the DNSSEC lifetime
change. Replace only the earlier candidate with the default-feature release
daemon from the [integrated forwarding build](../../s05/integrated-forwarder-d91aae8d/build.json).
Use the retained baseline at `825426c5` from the [first run](../vm108-cache-qualification/plan.json).
Both are independently built, locked offline Rust 1.99.1 release binaries.
Bind the baseline build log and the candidate Cargo compiler messages to
their earlier records. The candidate build emitted JSON compiler messages.
The collector records the equivalent build command without the output format.

Use the collector from `b021f6bf`, four fresh processes in baseline,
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

## Repeat with paired memory readings

The first attempt at `27124443` completed all four processes but failed
the resource check. The first baseline process reported a final VmHWM
of 11,900 KiB below 92 earlier VmRSS readings. Preserve the entire attempt
as excluded evidence. Its memory readings cannot be reconstructed.

Repeat all four ID-wrap controls and the complete four-process sequence
using the same binaries and DNS workload. For this repeat, retain the
VmRSS and VmHWM fields together from each existing process status read
before timing, after every cycle and at the end. Reject missing, nonpositive
or non-integer counters and any pair with VmRSS above its own VmHWM.
Report the maximum observed VmHWM and the final VmHWM separately. Reject a
peak inconsistent with the recorded maximum. Keep the original resource
checks for earlier reports. Compare the two releases only within this repeat.

## Repeat after an incomplete fourth process

The first attempt with paired counters completed three processes. During
the last baseline, batch 62,233 yielded zero of eight replies and zero peer
queries before timeout. Shutdown also timed out. The host was under memory
pressure during an unrelated build. Causation is unknown. Exclude all three
completed samples from the result. Repeat the entire plan, controls, order
and timeouts unchanged in a fresh namespace and output directory.
