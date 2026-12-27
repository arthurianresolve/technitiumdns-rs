# VM108 mixed-TTL cache replay at `d91aae8d`

All four processes verified 139,264 DNS replies each, **557,056 in total**.
The baseline (`825426c5`) refetched the hot name at every pressure boundary. The
candidate (`d91aae8d`) served it from cache at all 512 candidate boundaries. Both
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
| 1 | Baseline | 296.654 | 12.57 | 139,264 | 256 | 5,504–11,940 | 11,940 | 11,764 | 1,344.0 |
| 2 | Candidate | 297.485 | 12.93 | 139,008 | 0 | 12,724–12,724 | 12,768 | 12,768 | 1,343.5 |
| 3 | Candidate | 297.235 | 13.20 | 139,008 | 0 | 12,684–12,684 | 12,684 | 12,684 | 1,325.5 |
| 4 | Baseline | 295.992 | 12.39 | 139,264 | 256 | 12,032–12,040 | 12,040 | 12,040 | 1,316.0 |

Each median summarizes 256 churn p99 values. Across all processes these
cycle values ranged from 1,155 to 9,494 µs. Elapsed time varied by
0.663 s between baseline runs and 0.250 s between candidate runs.
The ratio of candidate to baseline mean elapsed time was 1.0035.
The fixed expiry waits account for 268.8 seconds per process.

Both candidate runs used more daemon CPU time and had higher maximum
observed VmHWM than either baseline run. Median churn p99 values overlapped.
The releases differ in more than the eviction policy, so these results
cannot isolate its cost. The first baseline ended at 11,764 KiB after
a recorded VmHWM of 11,940 KiB. Retaining the paired readings exposed the
decline without losing the earlier observation.

The shared x86-64 VM ran Linux 6.12.122+deb13-cloud-amd64 with glibc 2.41.
The process boundaries and five-second samples recorded one-minute load
of 0.036–9.854 and available memory of 0.53–1.85 GiB.
CPU frequency controls were unavailable. Other host activity was possible.

## Memory sampling and excluded attempts

The [initial plan](initial-plan.md), [frozen inputs](excluded-plan.json)
and [excluded attempt](excluded-rss.json) retain the failed measurement at
`27124443`. All 557,056 DNS replies passed. The first baseline process
reported a final VmHWM of 11,900 KiB below 92 earlier VmRSS readings,
including 12,084 KiB. The [previous replay](../vm108-cache-608c18b5/README.md#excluded-attempt)
also encountered a lower final reading. The cause remains unknown.

The repeat at `b021f6bf` retained VmRSS and VmHWM together from each
existing Linux status read. Both boundaries and every cycle must report
positive values with VmRSS at most the simultaneous VmHWM. The checker
recomputes the maximum of the 258 recorded high-water readings for each
process. These kernel readings are approximate. The maximum is an observed
value. Memory use between samples remains uncertain. No sample
from the excluded attempt contributes to the table.

The [first paired attempt](incomplete.json) stopped at batch 62,233
during the last baseline. No replies or peer queries arrived before the
deadline. The process also timed out during shutdown. The host showed
memory pressure and another build was active. The cause remains unknown.
The three completed processes remain excluded. All four processes ran
again under the same plan and timeouts.

## Reproduction and limits

Run `python3 -B tools/reference/verify_vm108_cache.py` from the repository
root with full Git history. The [checker](../../../tools/reference/verify_vm108_cache.py)
verifies all three evidence sets, the retained baseline, the candidate's
[stock release](../../s05/integrated-forwarder-d91aae8d/build.json),
the current runtime objects, all ID-wrap controls and per-cycle counts.

Two runs per release under shared load support the observed refetch counts.
They cannot establish a latency improvement, production memory requirements,
eviction-lock costs or long-term stability. Representative load, Q042 service
limits, independent review and S15 acceptance remain open.
