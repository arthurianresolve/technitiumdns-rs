# MI-028 sorted ECS prefix trial

Keep the scanner in the daemon. The sorted table took longer on the two-scope
mix from the controlled S05-ECS-001 overlap workload. With 64 disjoint scopes
it reduced lookup time but increased admission and replacement time. The
distribution of scopes in representative deployments remains unknown.

## Workload

The [archived daemon replay](../overlap-views/README.md) at `0ffdc971`
used two private views, four upstream transports and three route positions.
The [extractor](../../../tools/perf/ecs_overlap_distribution.py) checks the
archive digest and follows the four consecutive publications and six warm
hits in each observer process. It groups the single A/IN question by route,
generation, unchecked status and signature requirement. It counts only
entries for that key. The observer sorts entries, so the ordinal here is the
order of publication reconstructed from successive snapshots. Physical
vector position was unobserved.

| ECS family | Daemon processes | Publications leaving 1 scope | Publications leaving 2 scopes | Warm hits on first publication | Warm hits on second publication |
| --- | ---: | ---: | ---: | ---: | ---: |
| IPv4 | 384 | 768 | 768 | 1,536 | 768 |
| IPv6 | 384 | 768 | 768 | 1,536 | 768 |

Every warm hit had two resident scopes in its own view. The isolated
[cache workload](../../../tools/perf/ecs_prefix_trial.rs) repeats the first,
second and first publication in alternating views. It uses overlapping
IPv4 `/24` and `/16` or IPv6 `/56` and `/48` scopes. Separate sweeps use
1, 4, 16 or 64 disjoint scopes per view, choosing first, last and first.
The earlier [scanner profile](../ecs-lookup-profile/README.md) uses a
different key, IPv6 width and hit mix. Compare only within this trial.

## Comparison

The [recorder](../../../tools/perf/ecs_prefix_profile.py) builds two temporary
copies of the explicit forwarder's `ScopedCache` from
`17123d49e4541f07111befb06b5db06e06de054b` with Rust 1.99.1 and the locked
offline dependency. The [candidate](../../../tools/perf/ecs_prefix_table.rs)
sorts the same vector by prefix length, network and usage, replaces swap
removal with ordered removal and searches retained prefix widths from longest
to shortest. Both use the production admission rules, namespace map,
expiration trees and FIFO capacity limit. The benchmark checks independent
expected answers, TTLs and public scopes, both publication orders, exact-source
fallback, zero source and absent ECS, stale retry, mixed families, view
isolation, oversize rejection, eviction and final release. These checks cover
the exercised schedules only.

Four fresh processes ran serially in scanner, index, index, scanner order.
Each ran two warmups and seven timed samples per workload. Each sample
measured 60,000 warm lookups, 2,048 admissions, 2,048 replacements of
existing entries and 2,048 expired entries removed in batches. The timers
include cache operations and loop overhead. Each cell below gives the two
index/scanner ratios of the adjacent process medians. A ratio above 1 means
more time per operation with the index.

| Family / scopes per key | Lookup | Admission | Replacement | Expiry | Reserved vector bytes across two views, both builds |
| --- | ---: | ---: | ---: | ---: | ---: |
| IPv4 / 2 | 1.32, 1.24 | 1.12, 1.11 | 1.08, 1.11 | 1.05, 1.01 | 768 |
| IPv6 / 2 | 1.21, 1.29 | 0.96, 1.04 | 0.95, 1.04 | 0.97, 1.01 | 768 |
| IPv4 / 64 | 0.26, 0.31 | 1.20, 1.21 | 1.29, 1.36 | 1.08, 1.06 | 12,288 |
| IPv6 / 64 | 0.16, 0.15 | 1.12, 1.10 | 1.15, 1.16 | 1.04, 0.98 | 12,288 |

The [report](report.json) records the full sweep, source and binary digests,
commands, host and process medians. Raw nanosecond totals are retained for
[scanner A](0-scan.stdout), [index A](1-index.stdout),
[index B](2-index.stdout) and [scanner B](3-scan.stdout). All four processes
exited successfully. Reserved bytes are vector capacity times element size.
Allocator overhead, maps, shared payloads and process RSS are excluded.

The shared KVM guest had eight visible CPUs and a one-minute load average
of 10.1. Scheduling noise was substantial. For example, the two IPv4
four-scope index process medians were 120 and 194 ns. No adoption threshold
was set. The ratios are descriptive. Representative daemon traffic,
miss rates, changing scope populations, allocation and RSS measurements,
daemon tail latency and independent review remain open under MI-028 and
Q043. This trial gives no acceptance or MC/DC credit.

## Reproduction

From a checkout with the recorded Git history, reconstruct the distribution,
source overlays, raw sample grid, medians and paired ratios offline.

```sh
python3 -B tools/perf/ecs_prefix_profile.py
```

To collect another trial, use committed inputs and an unused directory.

```sh
python3 -B tools/perf/ecs_prefix_profile.py --record --folder .reference/ecs-prefix-new
```
