# Loopback performance diagnostics

Run the locked release daemon and synthetic peers in a private Linux namespace.
The combined JSON retains the observations. Markdown summarizes verified replies
and upstream work. SmartDNS inspired the idea of reporting named workloads.
All implementation, inputs and comparisons here are project-owned.

Each diagnostic build also writes `build-environment.json`. It binds the
source commit and dirty-state digest, Rust/Cargo 1.99.1 identities, lockfile,
profile, build commands, executable digests, operating system, CPU model and
affinity, CPU policy, cgroup limits and capture-time load. The record omits
hostnames, network addresses, environment-variable values and absolute
artifact paths. Its scope is always `shared-host-loopback-diagnostic`.
[Design inspiration](https://github.com/mokeyish/smartdns-rs/tree/2ff10f0d5e47ad5d534eeb12531db632bb5e12b0/contrib/perf)

| Cases | Workload | Observations |
| --- | --- | --- |
| S05-DOT-REUSE, S05-FORWARD-002 | Three fresh daemons, one warm-up, 64 distinct queries, 64 repeats | Per-query latency, verified owner/address/TTL, exact ordered peer questions checked at each phase, handshake counts |
| S03-EGRESS-001, S05-FAILURE-001 | Two DoT views, idle expiry, warm repeat | Verified replies, cross-view connection separation and reconnect |
| S05-ADMISSION-001, S05-FAILURE-001 | PROXY client fairness and route health off/on | Answer and peer counts, unanswered requests, recovery time |
| Q025 | 2,048 sequential cold lookups, 256 excess requests over eight windows | Existing recursive peer observer, p99, child RSS, recovered lookup |
| S05-ECS-001, S05-CACHE-ADMISSION-001 | 20 family/size/insertion-order combinations and two synthetic positive records across restart | Nanoseconds per cache lookup, policy identity, remaining TTL and admission checks |
| S05-ECS-001, MI-028 | Source-bound linear versus hybrid ECS lookup at 1/2/4/16/64 scopes per key in IPv4 and IPv6 | Paired lookup, admission, replacement and expiry ratios; synthetic correctness contract; diagnostic only |
| S05-ECS-001, MI-028 | Real `tdnsd` UDP resolution through a controlled synthetic peer, with 1/4/16/64 policy views, 1/2/4/16/64 ECS scopes, cold fill, warm hits, 90/10 warm/miss traffic and new-scope churn in IPv4 and IPv6 | Raw client latency, verified peer-query counts, process RSS and high-water RSS; diagnostic only |
| S15-IO-001 diagnostic | Separate authority, policy, positive and negative warm, and cold batches, then an equal mix | 16 batches of eight per scenario, correlated DNS replies, question, flags, EDNS, TTL, source, upstream work, raw latency, CPU ticks and RSS |
| S15-IO-001 diagnostic | [Bounded ready-loop and request-slot experiment](../evidence/s15/udp-turn-f0aedd8d/README.md), compared with stock and first-poll dispatch | Twelve paired blocks per series, low-load and post-idle CPU/p99, saturation goodput, overload losses, correctness controls and allocation estimates; no candidate met the full local screen |
| S15-IO-001 warm-cache gate | Positive A and NXDOMAIN with SOA primed through controlled peers in two source-selected UDP views, then 100 timed reads per view and answer type | 400 verified client answers, zero timed peer queries per view and answer type, binary/source/harness identity and negative-control rejection |
| S15-IO-001 diagnostic | Held cold requests at 15/16/17 from one IP and 127/128/129 from ten IPs, followed by a fresh lookup | Default ingress limits, 160 resolver workers, upstream admissions before release, unanswered IDs and recovery |

## Reproduce

From the repository root, use Rust 1.99.1, Python 3, OpenSSL and iproute2.
The CI workflow records the toolchain, source, worktree status, host CPU,
build command, binary and lockfile hashes. For a local run:

```sh
set -eu
mkdir -p .reference/perf
record=$(mktemp -d .reference/perf/loopback.XXXXXX)
target_dir=${CARGO_TARGET_DIR:-target}
cargo +1.99.1 build --release --locked --offline -p tdnsd -p tdns-cache
rustc +1.99.1 --edition 2024 -O -D warnings tools/perf/cache_trial.rs \
  -L "dependency=$target_dir/release/deps" --extern "tdns_cache=$target_dir/release/libtdns_cache.rlib" \
  -o "$record/cache-trial"
python3 -B tools/perf/record_environment.py \
  --artifact daemon="$target_dir/release/tdnsd" --artifact cache-trial="$record/cache-trial" \
  --output "$record/build-environment.json" --scope shared-host-loopback-diagnostic \
  --profile release \
  --build-command 'cargo +1.99.1 build --release --locked --offline -p tdnsd -p tdns-cache' \
  --build-command 'rustc +1.99.1 --edition 2024 -O -D warnings tools/perf/cache_trial.rs -L dependency=<target-dir>/release/deps --extern tdns_cache=<target-dir>/release/libtdns_cache.rlib -o <record-dir>/cache-trial' \
  --rustflags 'Cargo release profile; cache-trial -O -D warnings'
timeout 120 unshare -Urn sh -ec 'ip link set lo up; exec bash tools/perf/collect.sh "$@"' \
  sh "$target_dir/release/tdnsd" "$record/cache-trial" "$record"
```

Open `published/report.md` or read `published/report.json`. Both files appear
together after successful verification. An existing report directory is
preserved. Failed producers leave partial records in `raw/` and return a
nonzero exit. CI retains those records and the run log. Use a fresh directory
for each invocation. [CI workflow](../../.github/workflows/performance-report.yml)

### ECS live-daemon profile (MI-028)

This profile sends synthetic UDP queries through the release `tdnsd` binary to
a controlled local peer. It verifies every response and returned ECS scope.
The default schedule covers both address families, four view counts, five ECS
scope counts, cold fills, four warm reads per resident scope, a 90/10 warm/miss
mix and new-scope churn. Two fresh daemon processes run the schedule with the
family order reversed. The report retains individual latency samples, exact
peer-query counts and RSS samples.

Build from the committed runtime source, then capture to a fresh directory.
The collector rejects dirty runtime inputs and will not replace an earlier
report. The verifier binds the report to the current source, harness, lockfile
and release binary.

```sh
cargo +1.99.1 build --release --locked --offline -p tdnsd --bin tdnsd
record_dir=$(mktemp -d .reference/perf/ecs-daemon.XXXXXX)
python3 -B tools/perf/ecs_daemon_profile.py --output "$record_dir/report.json"
python3 -B tools/perf/verify_ecs_daemon_profile.py \
  --report "$record_dir/report.json" --binary target/release/tdnsd
```

Reduced `--families`, `--views` or `--scopes` schedules are useful for
harness smoke checks; the verifier intentionally accepts only the complete
default workload matrix. This loopback profile is diagnostic. Its synthetic
scope counts and hit rates do not describe deployment traffic, and its RSS
samples do not isolate cache allocation or kernel socket memory. Keep MI-028
open until representative scope, hit and churn distributions and target-load
tail latency and memory are measured.

The recorded [release profile](../../evidence/s05/ecs-daemon-profile/README.md)
passed the full verifier. Its individual samples and exact peer counts remain
in the linked report; the measurements are not production qualification.

### Hybrid ECS scope index

The paired [scope-index profile](ecs_scope_index_profile.py) builds the
pre-change scanner and the current committed cache implementation separately
from pinned source revisions. It uses the same fixed dual-stack workloads,
alternating process order and seven samples per workload. The candidate keeps
the linear path below 16 scopes and uses ordered insertion/removal plus
prefix-key lookup at and above that threshold. It records lookup, admission,
replacement and expiry costs, reserved vector capacity, source hashes and raw
logs. This comparison checks the implementation crossover; it does not supply
representative deployment distributions or target-host qualification.

Run only from a clean committed candidate tree. By default the scanner source
is `HEAD^`; use `--baseline` to name another reviewed scanner commit.

```sh
python3 -B tools/perf/ecs_scope_index_profile.py --record \
  --folder .reference/ecs-hybrid-rerun
python3 -B tools/perf/ecs_scope_index_profile.py \
  --folder .reference/ecs-hybrid-rerun
python3 -B tools/perf/ecs_scope_index_profile.py
```

The [hybrid cache trial](../../evidence/s05/ecs-hybrid-trial/README.md)
compares the prior scanner with the 16-scope promotion threshold in two
independent captures, each with four fresh processes and seven samples per
workload. Both reports bind the source versions, run the same correctness
contract in each binary and retain raw output digests. The measured
high-cardinality lookup gain is paired with higher admission or expiry cost in
some workloads; it does not qualify deployment traffic.

The [current-candidate release-daemon profile](../../evidence/s05/ecs-daemon-hybrid-profile/README.md)
checks the hybrid cache through tdnsd in two independent release processes,
with dual-stack view and scope matrices, exact controlled-peer counts, raw
client latencies and process RSS. Capture a new diagnostic with:

```sh
cargo +1.99.1 build --release --locked --offline -p tdnsd --bin tdnsd
record_dir=$(mktemp -d .reference/perf/ecs-daemon-hybrid.XXXXXX)
python3 -B tools/perf/ecs_daemon_profile.py --output "$record_dir/report.json"
python3 -B tools/perf/verify_ecs_daemon_profile.py \
  --report "$record_dir/report.json" --binary target/release/tdnsd
```

This profile verifies current-candidate integration; it does not compare the
full daemon with the pre-index scanner or establish target deployment capacity.

To inspect archived DoT measurements independently:

```sh
python3 -B tools/perf/report_forwarding_tls.py raw.jsonl --output-dir new-report
python3 -B -m unittest discover -s tools/perf -p 'test_*.py'
```

Version 2 checks every peer question on warm-up, cold and warm boundaries.
The identified legacy producer counted upstream queries only across the full
run. Its report labels the repeated questions without claiming per-phase
cache hits. Input and reporter digests accompany both formats.

The S15 warm-cache gate emits schema 3. It proves each source address selects
its configured view and controlled peer, records both peers' counters around
every timed reply, and requires distinct in-range query IDs across all four
rows. The combined report checks the warm-cache harness and daemon digests
against the current candidate before publishing the diagnostic.
[Historical baseline](../../evidence/s05/DOT-CONNECTION-PROFILE.md)

### Synthetic restart

The [MI-039 development trial](../../evidence/s05/ROUTE-AND-CACHE-TRIALS.md#mi-039-mixed-expiry-and-policy-changes)
uses a fresh snapshot path. The first process writes two fixed A records.
The second requires the explicit `restore` argument and compares settings,
expiry and charged bytes. From the repository root, with an unused
`.reference/cache-restore-build` directory:

```sh
cargo +1.99.1 build --release --locked --offline -p tdns-cache --target-dir .reference/cache-restore-build
rustc +1.99.1 --edition 2024 -O -D warnings tools/perf/cache_trial.rs \
  -L dependency=.reference/cache-restore-build/release/deps \
  --extern tdns_cache=.reference/cache-restore-build/release/libtdns_cache.rlib \
  -o .reference/cache-restore-build/trial
PYTHONPATH=tools/perf:tools/reference python3 -B - <<'PY'
from pathlib import Path
from run_operational_trials import cache_trial
root = Path('.reference/cache-restore-build')
result = cache_trial(root / 'trial', root)
print(result['restart'])
print(len(result['selection']), 'ECS rows')
print(len(result['recency']), 'recency rows')
PY
```

## Interpretation

Latency percentiles pool individual samples within one workload. p50 uses
the median and p95/p99 use nearest rank. UDP rates divide verified replies by
the sum of batch elapsed times. The deliberate 50 ms hold is included in
overload latency and throughput. An unanswered request is observed at the
client within a bounded quiet window. The peer independently checks admission
before releasing the held work. Child CPU has kernel clock-tick resolution.
Process high-water RSS is cumulative across the socket trial. The cache
microbenchmark measures an in-process lookup. Its restart case uses two synthetic
records and a second process.

Shared-host loopback data cannot establish production capacity or a speedup.
Q042 still requires a target load and budgets, repeated matched baseline and
candidate runs, confidence intervals, allocations, per-stage drop counters
and independent generator/NIC observations. No compatibility deviation or
slice acceptance changes on the strength of these diagnostics.
[Q042 release criteria](../../technitiumdns-rs/Technitium-Rust-Authority-Checks.md#q042-socket-performance-and-optional-acceleration)
The [campaign manifest](../../evidence/performance/q042-qualification-plan.json)
keeps historical shared-host results diagnostic and records the still-missing
target-host inputs. The checker refuses to award target qualification from a
loopback environment record.

The [Q042 rehearsal](Q042.md) prepares a private paired schedule and
screens phase summaries without sending traffic. It keeps target approval
open even when all numerical thresholds pass.

The [comparative benchmark](Q042.md#prepare-a-comparative-benchmark) uses
five alternating pairs and an external generator. Keep it separate from
loopback regressions, the dedicated reference profile and deployment
qualification. The [Q042 receiver replay](../../evidence/s15/q042-fd337d68/README.md)
runs experimental binaries in disposable copies. CI replays the two-cache
Rust regression on isolated loopback. Full Technitium comparisons are
development-only.

## Cache recency decision

The `S05-CACHE-ADMISSION-001` trial compares insertion-order eviction with
promoting each hit by reinserting it through the same bounded cache API.
Each policy runs four times on the same three deterministic traces in
alternating order. Each run starts empty with room for 64 entries. Both
policies check answer identity, bounded storage and the original TTL deadline.
A separate ordered-map model verifies the hit and write counts.

| 32,768 accesses | FIFO misses / writes | Promotion misses / writes |
| --- | ---: | ---: |
| 32 resident keys | 32 / 32 | 32 / 32,768 |
| Unique sequential keys | 32,768 / 32,768 | 32,768 / 32,768 |
| 32 hot keys with a unique key every fourth access | 14,336 / 14,336 | 8,224 / 32,768 |

Keep insertion-order eviction as the default. Promotion by reinsertion
saved 6,112 synthetic fills on the mixed trace but did 18,432 additional cache
writes there. It also replaced entries on 32,736 resident hits without saving
a fill. The report retains elapsed time for every run. Production adoption
would require representative access traces, resolver-level upstream latency
and lock contention measurements. This trial covers live, unscoped positive
answers. The later bounded SIEVE trial uses a visited bit on fresh hits. Four paired daemon runs observed 736 fewer hot peer calls per 4,096 requests. The operator flag, reference cache counts, latency ranges and replay command are in the [EtchDNS forwarding trials](../../evidence/s05/ETCHDNS-FORWARDING.md).
[Existing admission observations](../../evidence/s05/CACHE-ADMISSION-REVIEW.md)

### SIEVE pressure trial

For `S05-CACHE-ADMISSION-001`, compare the unbounded scan at `8c979694`
with the 256-mark limit. Keep FIFO as the default. Build each revision
in a separate, empty target directory. Use the same candidate
[`sieve_pressure.rs`](sieve_pressure.rs) for both builds.

```sh
# Run from each clean checkout with absolute paths for TARGET and HARNESS.
CARGO_TARGET_DIR="$TARGET" cargo +1.99.1 build --release --locked --offline -p tdns-cache
rustc +1.99.1 --edition 2024 -O -D warnings "$HARNESS" \
  -L "dependency=$TARGET/release/deps" \
  --extern "tdns_cache=$TARGET/release/libtdns_cache.rlib" -o "$TARGET/pressure"
timeout 120s taskset -c 7 "$TARGET/pressure"
```

Run four pairs in AB, BA, AB, BA order with A as baseline. Use one release
build per revision, a fresh process for every run and no concurrent builds.
For each pressure case discard five warmups then retain all 101 timings.
Record failures and timeouts. Any failure, changed harness or unexpected
answer, expiry, victim count, charge or refetch count invalidates the run.
Time expiry purge, stale reclamation and insertion inside an uncontended
mutex. Exclude setup, visit marking, lock acquisition, validation and final
purge. The daemon uses an asynchronous mutex. This trial cannot measure
waiter latency, scheduling or network performance.

The local trial criterion is a median paired candidate/baseline p99 ratio
at most 0.50 for 16,384 visited entries, with zero SIEVE hot refetches at
64, 1,024, 4,096 and 16,384 entries. Use nearest-rank p99 within each
process. Report the other sizes, eight-victim byte pressure and cold control
separately. This criterion supplies no release threshold or acceptance credit.
