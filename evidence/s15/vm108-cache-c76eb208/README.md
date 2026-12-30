# VM108 mixed-TTL replay at `c76eb208`

All 557,056 replies matched. The candidate kept the hot answer cached
through all 512 pressure boundaries. The baseline refetched it at every
boundary. The four DNS ID-wrap controls passed before timing.

[Predeclared workload](REPLAY-PLAN.md) · [Frozen build and run plan](plan.json) ·
[Cycle and environment samples](report.json)

| Run | Release | Elapsed s | Daemon CPU s | Hot refetches | Peak KiB | Median cycle p99 µs |
|---:|---|---:|---:|---:|---:|---:|
| 1 | Baseline `825426c5` | 294.092 | 11.25 | 256 | 11,944 | 1,177 |
| 2 | Candidate `c76eb208` | 294.460 | 12.01 | 0 | 13,328 | 1,222 |
| 3 | Candidate `c76eb208` | 294.566 | 12.05 | 0 | 13,276 | 1,228.5 |
| 4 | Baseline `825426c5` | 293.131 | 10.87 | 256 | 11,776 | 1,156.5 |

The candidate used 24.06 CPU seconds across its two runs, up 8.8% from
22.12 seconds. The highest process memory sample rose by 1,384 KiB
(11.6%). The elapsed times include 256 deliberate 1.05-second expiry
waits per process. Each p99 column entry summarizes 256 churn phases.

The ordinary candidate release matched the [forwarder binary](../../s05/integrated-forwarder-c76eb208/build.json)
byte for byte. Its fresh Cargo message stream differed in ordering. The
complete sorted messages matched, and the plan records the retained build
log digest. The baseline matched the retained baseline binary and log.
Both used locked Rust 1.99.1. The runs used CPU 7 in isolated loopback,
with other project captures paused. The 232 five-second samples showed
one-minute system load between 0.05 and 1.38.

This comparison covers S05-NATIVE-EXPIRED-EVICTION and S15-IO-001 on
a shared VM. It compares two releases with multiple intervening changes.
It cannot isolate the cost of the new index or establish a service limit.
The [proposed paced pilot](../../../tools/perf/VM108-PILOT.md) uses a
different workload and remains unmeasured.
