# MI-028 hybrid ECS scope-index trial

This source-bound `S05-ECS-001` microbenchmark compares the pre-index linear
scanner with the committed threshold-16 implementation. The candidate retains
the linear selector below 16 scopes per cache key and uses a sorted in-place
prefix vector at 16 or more. It changes no answer ownership or cache partition
key. The cache regression compares indexed selection with the existing linear
precedence oracle and exercises replacement, expiration and capacity release.

## Revisions and method

| Role | Revision | Implementation |
|---|---|---|
| Scanner | `10f2e50cd96cf6c200478852f1ad4c6db86b8b09` | Linear scope search. |
| Candidate | `96fc4a13b8a5a1cfc6a9852d5d1b7353e370ec47` | Hybrid linear/indexed scope search with threshold 16. |

The [source-bound recorder and verifier](../../../tools/perf/ecs_scope_index_profile.py)
compiled both libraries independently with Rust 1.99.1 and the locked offline
dependency. Two independent captures each ran four fresh processes in scan,
candidate, candidate, scan order. Each process used two warmups and seven timed
samples for ten workloads: IPv4 and IPv6 with 1, 2, 4, 16 or 64 scopes per key.
A sample measured 60,000 warm lookups, 2,048 admissions, 2,048 replacements and
expiry of the same number of entries. The overlapping two-scope schedule
reproduces the observed S05 workload; larger schedules use disjoint scopes to
isolate cardinality. Each sample checks answer identity, public ECS scope, TTL,
replacement and final entry/byte release. A separate preflight checks
exact-source fallback, stale retry, mixed families, view isolation, over-limit
rejection and eviction. The independent repeat report and process logs are in
[ecs-hybrid-trial-repeat](../ecs-hybrid-trial-repeat/README.md).

## Results

Each cell spans both source-bound captures, all adjacent process pairs and IPv4
plus IPv6. Values below 1 indicate less elapsed time for the candidate. These
are descriptive process-median ratios, not confidence intervals.

| Scopes per key | Lookup ratio range | Admission ratio range | Replacement ratio range | Expiry ratio range | Vector-reservation ratio |
|---:|---:|---:|---:|---:|---:|
| 1 | 0.76–1.07 | 0.80–1.10 | 0.73–1.02 | 0.78–1.08 | 1.00 |
| 2 | 0.65–1.05 | 0.77–1.12 | 0.72–1.04 | 0.78–1.12 | 1.00 |
| 4 | 0.71–1.02 | 0.75–1.15 | 0.67–1.00 | 0.80–1.12 | 1.00 |
| 16 | 0.35–0.81 | 0.62–1.10 | 0.68–1.42 | 0.71–1.18 | 1.00 |
| 64 | 0.18–0.36 | 0.80–1.28 | 0.58–1.21 | 0.84–1.39 | 1.00 |

Both captures show large-vector lookup gains, with candidate/scanner ratios of
0.35–0.81 at 16 scopes and 0.18–0.36 at 64. At 1–4 scopes the paired results
vary around unity with no consistent direction. Admission, replacement and
expiry ratios also vary substantially between process pairs; the sorted
representation can cost more to maintain. Vector capacity was the same in both
builds, but this does not measure allocator overhead, maps, shared payloads,
process RSS or kernel memory.

The host was an eight-CPU KVM guest on an AMD Ryzen 7 5800U. CPU frequency and
power policy were unavailable, and background load was not controlled. This
trial does not establish a production speedup. Deployment scope cardinality,
hit/write mix, churn, target-load peak memory and tail latency remain
unmeasured. Keep MI-028 and Q043 open pending representative workloads and
independent review.

## Retained evidence and verification

The [first report](report.json) and [independent repeat report](../ecs-hybrid-trial-repeat/report.json)
record both source revisions, toolchain, input and binary hashes, process order,
workload summaries and paired ratios. Raw sample totals and process logs are
retained for [scanner A](0-scan.stdout), [candidate A](1-index.stdout),
[candidate B](2-index.stdout) and [scanner B](3-scan.stdout). Build logs are
retained beside them. The verifier reconstructs every summary and rejects
source, workload, order or artifact changes. Both captures were verified
against the current candidate tree.

```sh
python3 -B tools/perf/ecs_scope_index_profile.py   --folder evidence/s05/ecs-hybrid-trial
python3 -B tools/perf/ecs_scope_index_profile.py   --folder evidence/s05/ecs-hybrid-trial-repeat
python3 -B -m unittest discover -s tools/perf -p 'test_ecs_scope_index_profile.py'
```
