# VM108 mixed-TTL replay at `a7330b6f`

Repeat the [VM108 plan](../VM108-CACHE-QUALIFICATION-PLAN.md) for
`S15-IO-001` and `S05-NATIVE-EXPIRED-EVICTION` after the resolver
signature-expiry correction. Compare the retained [baseline at `825426c5`](../vm108-cache-qualification/plan.json)
and the [stock forwarding release at `a7330b6f`](../../s05/integrated-forwarder-a7330b6f/build.json).
Both builds used locked, offline Rust 1.99.1 and default release features.
The candidate log contains JSON compiler messages. Verify both log and
binary identities before starting.

Use the collector at `48af38e9` with the same code as `b021f6bf`.
Run two ID-wrap controls per binary before timing. Use one fresh loopback
namespace and CPU 7. Start four independent processes in baseline,
candidate, candidate, baseline order. Run 256 cycles each without extra
warm-up. Keep all runs and five-second load samples. Run no other builds
or tests for this task during the timed comparison.

Expect 544 verified replies per cycle, one baseline hot refetch per cycle
and zero candidate hot refetches. Check each paired RSS and high-water
reading, including both boundaries. Report per-process elapsed and CPU
seconds, memory ranges and median of 256 churn p99 samples. Compare means
descriptively. Two runs per release on a shared VM cannot establish a
production limit or latency improvement. No performance margin or Q042
service limit has been agreed.

## Repeat after an incomplete comparison

The final baseline of the first attempt returned SERVFAIL in the pressure
batch for `n127825.forward.example.com`. This was cycle 235. Exclude all
three completed processes. Retain the failed attempt separately. Repeat
the four controls and the complete four-process sequence without changing
the workload, order, timeouts, build identities or acceptance checks.
