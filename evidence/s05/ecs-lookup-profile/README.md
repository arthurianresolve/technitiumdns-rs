# MI-028 synthetic ECS lookup profile

This profile measures the existing `ScopedCache::lookup` path for
`S05-ECS-001` and `MI-028`. It is a baseline for deciding whether to build an
indexed candidate; it is not evidence that an index would improve daemon
performance.

## Workload and result

The benchmark covers 1, 4, 16 and 64 isolated policy views for both IPv4 and
IPv6. Each view retains 1, 2, 4, 16 or 64 ECS scopes under one cache key. IPv4
uses `/24` scopes and IPv6 uses `/64` scopes. Every timed lookup selects the
final inserted scope, forcing the linear selector to scan every eligible scope
for that key. The metric includes namespace lookup and ECS scope selection.
Each combination has two warmups and seven timed samples. Two serialized fresh
processes use the same release binary and reverse the family order to expose
family-order effects.

Across view counts, IPv4 one-scope process medians ranged from 65.7 to 106.5
ns per lookup and its 64-scope medians from 389.0 to 413.1 ns. IPv6 one-scope
medians ranged from 71.1 to 72.9 ns; its 64-scope medians ranged from 708.5 to
748.0 ns. The single 106.5 ns IPv4 one-scope median shows the shared VM's
scheduling noise. These synthetic results do not establish production
cardinality, traffic distribution, throughput or tail latency.

The current decision is to keep the scanner and not add an index from this
profile. Before reconsidering, measure representative integrated-daemon
scope cardinality and hit position, then compare a behavior-equivalent index
against the scanner for lookup latency, memory, admission, expiration and
churn. Preserve exact-source fallback, scope-zero behavior and per-view
isolation in that comparison.

## Source and artifacts

The standalone benchmark lives under `tools/perf`, outside the runtime crate
source tree used by behavioral evidence. The profile binds the cache runtime
files, `tdns-cache` manifest, workspace lockfile and benchmark source by
SHA-256. Runtime source matched recorded base commit
`ef05b317b83eb185060a85f9219937ccd4c1b8d2`. Both process records use the same
release binary digest. Raw CSV, stderr and build logs are retained in the
capture directory named by [`report.json`](report.json). The recorder writes a
fresh capture directory and atomically publishes the report only after both
processes validate.

## Requalification

From the repository root, validate source bindings, raw artifacts, CSV/JSON
agreement, dimensions, sample medians, build inputs and the recorded run plan:

```sh
python3 -B tools/perf/record_ecs_lookup_profile.py
python3 -B tools/perf/verify_ecs_lookup_profile.py
python3 -B -m unittest discover -s tools/perf -p 'test_record_ecs_lookup_profile.py'
python3 -B -m unittest discover -s tools/perf -p 'test_verify_ecs_lookup_profile.py'
```

The recorder builds once with Rust 1.99.1 and runs the same artifact twice in
fresh processes, retaining stdout and stderr separately. Keep every changed
runtime source, workload and output digest bound to the report. A changed
workload is a new profile and must not be mixed with these observations.
