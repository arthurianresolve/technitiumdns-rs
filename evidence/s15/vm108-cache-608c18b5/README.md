# VM108 mixed-TTL cache replay at `608c18b5`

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

| Run | Release | Elapsed s | Daemon CPU s | Peer queries | Hot refetches | Sampled RSS KiB | Peak KiB | Median cycle p99 µs |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | Baseline | 297.424 | 12.92 | 139,264 | 256 | 11,852–11,860 | 11,860 | 1,354.0 |
| 2 | Candidate | 299.897 | 14.41 | 139,008 | 0 | 12,932–12,932 | 13,028 | 1,463.0 |
| 3 | Candidate | 299.803 | 14.11 | 139,008 | 0 | 12,680–12,680 | 12,836 | 1,446.5 |
| 4 | Baseline | 296.958 | 12.57 | 139,264 | 256 | 11,940–11,948 | 11,948 | 1,295.5 |

Each median summarizes 256 churn p99 values. Across all processes these
cycle values ranged from 1,108 to 11,985 µs. Elapsed time varied by
0.466 s between baseline runs and 0.094 s between candidate runs.
The ratio of candidate to baseline mean elapsed time was 1.0089.
The fixed expiry waits account for 268.8 seconds per process.
Both candidate processes used more CPU time and had higher median churn
p99 values and peak RSS than either baseline process. The builds differ
in more than their eviction policy, so the trial cannot isolate its cost.

The shared x86-64 VM ran Linux 6.12.122+deb13-cloud-amd64 with glibc 2.41.
The process boundaries and five-second samples recorded one-minute load
of 0.776–2.910 and available memory of 1.28–1.87 GiB.
CPU frequency controls were unavailable. Other host activity was possible.

## Excluded attempt

The [first attempt](excluded-rss.json) followed the [initial plan](initial-plan.md).
Its machine-readable plan and ID-wrap controls were byte-identical to
those of the repeat. All four processes completed the DNS schedule.
In the last baseline process, 246 cycle RSS samples exceeded the final
kernel high-water reading. The maximum sample was 12,156 KiB and the
reported high-water mark was 12,020 KiB. The cause remains unknown.
The checker rejects this attempt. All results above come from a fresh
four-process repeat with the original resource checks intact.

A local Python import-path error during repeat preparation stopped before
timing. Using the repository checker resolved the error and the repeat
passed preflight.

## Reproduction and limits

Run `python3 -B tools/reference/verify_vm108_cache.py` from the repository
root with full Git history. The [checker](../../../tools/reference/verify_vm108_cache.py)
verifies both evidence sets, the retained baseline, the candidate's
[stock release](../../s05/integrated-forwarder-608c18b5/build.json),
the current runtime objects, all ID-wrap controls and per-cycle counts.
The `608c18b5` replay is historical: after `647fc959` changed the vendored
DNSSEC runtime, the current-source check rejects this candidate binding. These
measurements remain scoped to their recorded binaries until a current-runtime
replay passes.

Two runs per release under shared load support the observed refetch counts.
They cannot establish a latency improvement, production memory requirements,
eviction-lock costs or long-term stability. Representative load, Q042 service
limits, independent review and S15 acceptance remain open.
