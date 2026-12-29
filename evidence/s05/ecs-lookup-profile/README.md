# MI-028 synthetic ECS lookup profile

This profile measures the existing `ScopedCache::lookup` path for
`S05-ECS-001` and `MI-028`. It is a baseline for deciding whether to build an
indexed candidate; it is not evidence that an index would improve daemon
performance.

## Workload and result

The benchmark uses 1, 4, 16 and 64 isolated policy views. Each view retains 1,
2, 4, 16 or 64 IPv4 ECS scopes under one cache key. Every timed lookup selects
the final inserted `/24` scope, forcing the linear selector to scan all scopes
for that key. The metric includes namespace lookup and ECS scope selection.
Each combination has two warmups and seven timed samples, repeated in two
serialized fresh processes using the same release binary.

Across all view counts, one-scope process medians range from 71.8 to 91.3 ns
per lookup. At 64 scopes they range from 440.3 to 528.3 ns. These are
descriptive results from one shared virtual machine. Scheduling noise is
visible, and the measurements do not establish production cardinality,
traffic distribution, throughput or tail latency.

The current decision is to keep the scanner and not add an index from this
profile. Before reconsidering, measure representative integrated-daemon
scope cardinality and hit position, then compare a behavior-equivalent index
against the scanner for lookup latency, memory, admission, expiration and
churn. Preserve exact-source fallback, scope-zero behavior and per-view
isolation in that comparison.

## Source and artifacts

The profile binds the cache runtime files, `tdns-cache` manifest, workspace
lockfile and benchmark source by SHA-256. Runtime source matched both the
recorded base commit `aae20e436daf20fdd7158087e89ba0e5b1a346a2` and the
requalified candidate tree. Both process records use the same release binary
digest. Raw CSV and stderr are retained beside [`report.json`](report.json).
The report records the compiler, host, command, workload plan and explicit
limitations.

## Requalification

From the repository root, validate source bindings, raw artifacts, CSV/JSON
agreement, dimensions, sample medians, build inputs and the recorded run plan:

```sh
python3 -B tools/perf/verify_ecs_lookup_profile.py
python3 -B -m unittest discover -s tools/perf -p 'test_verify_ecs_lookup_profile.py'
```

To collect another baseline, use the pinned toolchain and run the benchmark
twice, serially, in fresh processes. Retain each process's stdout and stderr
separately. Do not mix the new records with these observations; create a new
report after updating its source and artifact hashes.
