# Local mixed-TTL replay at `c1ee97d7`

Repeat the [VM108 workload](../vm108-cache-a7330b6f/REPLAY-PLAN.md) for
`S15-IO-001` and `S05-NATIVE-EXPIRED-EVICTION` using the retained
`825426c5` baseline and [stock release](../../s05/integrated-forwarder-c1ee97d7/build.json).
Keep the same five collector inputs, locked offline Rust 1.99.1, two ID-wrap
controls per binary, loopback isolation and CPU 7. Check 256 cycles of
544 replies per process in baseline, candidate, candidate, baseline order.
Require one baseline hot refetch per cycle and zero for the candidate.

This shared-host diagnostic runs alongside other qualification work.
The VM108 workload label identifies the schedule. The timings and memory
samples describe these runs only. They establish neither a performance
improvement nor a Q042 deployment limit.
