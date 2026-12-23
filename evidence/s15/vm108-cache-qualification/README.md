# VM108 mixed-TTL cache qualification

Four alternating release-daemon processes verified **557,056 replies** on
the user-designated VM108. Each ran 256 pressure cycles, four times the
earlier per-process workload. The candidate avoided the hot refetch at all
512 candidate boundaries; the baseline refetched at all 512 baseline boundaries.
Candidate RSS varied by 8 KiB within each five-minute process. This supports
the stated cache behavior on this fixed workload; Q042/S15 acceptance remains open.

[Frozen plan](../VM108-CACHE-QUALIFICATION-PLAN.md) ·
[Premeasurement record](plan.json) · [All process and cycle samples](report.json)

## Method and identities

The baseline is `825426c`; candidate runtime objects match `68700e9`.
Independent locked, offline Rust 1.99.1 default release builds reproduced the
earlier binary hashes `9afb87de…` and `d597d437…`. The report records full
commits, runtime trees, compiler, build-log hashes and workload source hashes.
The initial Python import-path failure stopped before measurement and is excluded.

The harness and children ran on CPU 7 in a fresh loopback-only namespace.
This was a shared Linux x86-64 VM, kernel 6.12.121+deb13-cloud-amd64, glibc
2.41. CPU frequency and power controls were unavailable. Other work ran on
the host; sampled one-minute load ranged from 0.075 to 2.426. Builds and tests
from this task were stopped during the timed trials.

Each cycle fills a 16-entry native cache with 512 distinct 60-second answers,
then one hot answer and 15 one-second answers. After 1.05 seconds it admits
15 further long-lived answers and reads the hot name. All DNS responses,
questions, IDs and corresponding peer work are checked independently. The
driver preserves unique names while wrapping the 16-bit DNS ID.

## Observations

| Order | Binary | Seconds | Verified replies | Peer queries | Hot refetches | RSS range, KiB | Median cycle churn p99, µs |
| ---: | --- | ---: | ---: | ---: | ---: | --- | ---: |
| 1 | Baseline | 298.197 | 139,264 | 139,264 | 256 | 12,104–12,112 | 1,443 |
| 2 | Candidate | 298.754 | 139,264 | 139,008 | 0 | 12,176–12,184 | 1,462 |
| 3 | Candidate | 296.532 | 139,264 | 139,008 | 0 | 11,780–11,788 | 1,317 |
| 4 | Baseline | 296.164 | 139,264 | 139,264 | 256 | 12,028–12,036 | 1,348.5 |

The last column is the median of 256 separate cycle p99s, not an overall
request p99. Individual cycle p99s ranged from 1,184 to 7,546 µs across the
four processes. Daemon CPU use was 13.36/13.72/12.60/12.47 seconds in run
order; a CPU tick was 10 ms. Most elapsed time is the prescribed expiry wait.
These samples do not establish a general latency or throughput improvement.

## Harness regression and limits

The [before A](id-wrap-before-a.json) and [before B](id-wrap-before-b.json)
controls reproduce the driver's unsigned-short overflow. The
[corrected A](id-wrap-after-a.json) and [corrected B](id-wrap-after-b.json)
controls each verify eight distinct questions spanning IDs 65,532 through
wrap, with no unanswered or duplicate reply. The same daemon binary is used
on both sides, isolating the harness correction. The long trial crosses this
boundary twice per process.

The [offline checker](../../../tools/reference/verify_vm108_cache.py) checks
source/build identities, premeasurement plan equality, every cycle's reply
and peer counts, resource samples, alternating order and ID-wrap controls.
It rejects missing cycles, changed peer work, omitted background samples
and invented service limits.

Production workload representativeness, longer soak duration, real heap
accounting, eviction-lock occupancy and dedicated-host behavior remain
unmeasured. There was no declared performance margin or service-limit
decision. An 8-KiB observed RSS range over these processes does not establish
leak freedom or production memory sizing. Keep those requirements and
independent compatibility review open.
