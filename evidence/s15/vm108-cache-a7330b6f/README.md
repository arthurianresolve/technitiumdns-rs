# VM108 mixed-TTL cache replay at `a7330b6f`

All four processes verified 139,264 DNS replies each, **557,056 in total**.
The baseline refetched the hot name at every pressure boundary. The
candidate served it from cache at all 512 candidate boundaries. Both
results repeat the [earlier observation](../vm108-cache-qualification/README.md)
for `S05-NATIVE-EXPIRED-EVICTION` and `S15-IO-001`.

[Replay plan](REPLAY-PLAN.md) · [Frozen inputs](plan.json) ·
[Process and cycle samples](report.json)

## Workload and results

The [collector](../../../tools/perf/qualify_vm108_cache.py) ran the
[16-entry workload](../VM108-CACHE-QUALIFICATION-PLAN.md) on CPU 7 in an
isolated loopback namespace. Each process ran 256 cycles. Each cycle
inserted 512 long-lived answers in batches of eight, one hot answer
and 15 one-second answers. After 1.05 seconds, 15 more insertions
preceded the hot read. The driver checked the questions, IDs, answers
and peer traffic. The four eight-question ID-wrap controls passed before
timing, twice per binary.

| Run | Release | Elapsed s | Daemon CPU s | Peer queries | Hot refetches | Sampled RSS KiB | Max HWM KiB | Final HWM KiB | Median cycle p99 µs |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | Baseline | 296.969 | 12.67 | 139,264 | 256 | 5,148–12,056 | 12,056 | 11,856 | 1,304.5 |
| 2 | Candidate | 298.131 | 13.54 | 139,008 | 0 | 12,652–12,652 | 12,808 | 12,808 | 1,348.0 |
| 3 | Candidate | 296.393 | 12.85 | 139,008 | 0 | 12,584–12,584 | 12,680 | 12,680 | 1,336.5 |
| 4 | Baseline | 296.844 | 12.81 | 139,264 | 256 | 11,820–11,828 | 11,828 | 11,828 | 1,359.0 |

Each median summarizes 256 churn p99 values. Across all processes these
cycle values ranged from 1,132 to 7,987 µs. Elapsed time varied by
0.124 s between baseline runs and 1.738 s between candidate runs.
The ratio of candidate to baseline mean elapsed time was 1.0012.
The fixed expiry waits account for 268.8 seconds per process.

The shared x86-64 VM ran Linux 6.12.122+deb13-cloud-amd64 with glibc 2.41.
The process boundaries and five-second samples recorded one-minute load
of 0.108–6.258 and available memory of 0.83–2.03 GiB.
CPU frequency controls were unavailable. Other host activity was possible.

## Memory sampling

The collector at `48af38e9` used the same five workload sources as the
[previous replay](../vm108-cache-d91aae8d/README.md). Each process supplied
258 paired VmRSS and VmHWM readings, including both boundaries. The checker
recomputes the maximum observed high-water value and checks that every
RSS reading falls within the simultaneous high-water reading. Sampling
cannot establish memory use between observations.

## Excluded attempt

In the [first attempt](initial-plan.md), the last baseline process
returned SERVFAIL (flags `0x8182`) for `n127825.forward.example.com`
during the pressure batch in cycle 235. The [three completed processes](incomplete.json)
remain excluded. The host showed memory pressure and a concurrent build
when inspected after failure. The collector did not retain a peer trace
for that query, so the cause remains unconfirmed. We repeated all four
ID-wrap controls and the complete schedule with the same builds, order
and deadlines. The two machine-readable plans were identical.

## Reproduction and limits

Run `python3 -B tools/reference/verify_vm108_cache.py` from the repository
root with full Git history. The [checker](../../../tools/reference/verify_vm108_cache.py)
verifies all four evidence sets, the retained baseline, the candidate's
[stock release](../../s05/integrated-forwarder-a7330b6f/build.json),
the current runtime objects, all ID-wrap controls and per-cycle counts.

Two runs per release under shared load support the observed refetch counts.
They cannot establish a latency improvement, production memory requirements,
eviction-lock costs or long-term stability. Representative load, Q042 service
limits, independent review and S15 acceptance remain open.
