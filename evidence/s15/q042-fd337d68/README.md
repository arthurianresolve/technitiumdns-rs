# Q042 socket and Q027 cache diagnostics

Keep the production socket path unchanged. The three Linux loopback series
verified **195,210 replies** across 180 processes, excluding primes and the
separate cache and shutdown controls. The rankings changed between series.
No series measured sustained capacity or isolated a socket bottleneck.
Defer acceleration under `S15-IO-002`. The [reference and deployment
plans](../../../tools/perf/Q042.md) still require independent traffic,
declared hosts and review.

## What ran

| Series | Build identities | Correct replies | Intentional nonresponses |
|---|---|---:|---:|
| [First](summary.json) | Harness `fd337d68`, stock `83d3874a`, disposable copy `ec3ce272`, identical runtime trees | 65,070 | 100 |
| [After forwarding reload](reload.json) | Harness, stock and disposable copy `4e603328` | 65,070 | 100 |
| [After reload refactor](refactor.json) | Harness, stock and disposable copy `a6f57f7d`, unchanged runtime at `9600a22b` | 65,070 | 100 |

Every summary records the clean checkout, build environment, executable
hashes, managed host hash, overlay sources, effective socket sizes and
ordered observations. The `diagnostic.columns` array defines the units and
order in each sample. CPU comes from process ticks at 100 Hz. Peak RSS is
the process high-water mark to that point. A zero tick delta does not
establish zero cost. The summaries preserve the digests of the local raw
records. Only normalized synthetic observations are checked in.

### Forwarder comparison

In each series five alternating pairs ran the pinned [Technitium core](../../s00/current/rebuild.json)
in a small [development host](../../../tools/perf/q042/Reference/Program.cs)
and the stock Rust explicit UDP forwarder. Each process answered 128 warm
positive, 128 warm NXDOMAIN, 128 distinct cold and 128 mixed questions.
The mixed batches contained four warm positives, two NXDOMAIN hits and
two distinct cold lookups. Each process made exactly 160 measured peer
queries. Both sides used a 100,000-entry limit and a controlled local peer.
An excluded setup attempt requested 100,000 entries from the native
resolver, which rejected the configuration above its 65,536 maximum.
The corrected comparison used the explicit forwarder throughout.

| Actor | First warm p99 | Repeat warm p99 | First mixed p99 | Repeat mixed p99 |
|---|---:|---:|---:|---:|
| Technitium core | 1,572 | 2,118 | 4,101 | 5,052 |
| Stock Rust | 383 | 500 | 391 | 473 |

After the reload refactor, the Technitium and Rust warm medians were
1,956 and 380 µs. Their mixed medians were 5,262 and 532 µs.

Values are medians of five process p99s in microseconds, using nearest
rank within each process. The short closed-loop batches include startup
effects such as .NET JIT compilation, client scheduling and peer time.
The small samples, simultaneous host activity and lack of an independent
generator preclude capacity, speedup and service-level claims.

### Receiver comparison

Five rotations per series alternated order across the disposable build's
runtime modes. Each process checked 128 replies each for authority, policy,
warm positive, distinct cold, warm NXDOMAIN and a mix of two authority,
two policy, two cold, one warm and one negative query. With 160 resolver
workers, the listener admitted 15/15, 16/16 and 16/17 from a single IP,
then 127/127, 128/128 and 128/129 across ten IPs. Each final cold lookup
worked. Every process therefore returned 1,199 of 1,201 answers. Holding
the upstream replies made the two intentional admission rejections visible.
The live checker correlated client, question, ID, records, TTL, sections,
EDNS and peer work. No extra response or peer query was accepted.

| Mode | Purpose | First mixed p99 (µs) | Reload (µs) | Refactor (µs) |
|---|---|---:|---:|---:|
| control | Ordinary direct receive in the instrumented build | 423 | 700 | 1,235 |
| queue | Request 2 MiB receive and send buffers | 415 | 547 | 1,307 |
| pool | Recycle at most 128 decoded request buffers | 531 | 524 | 1,080 |
| workers | One fixed mailbox per admission slot | 357 | 405 | 2,660 |
| single | One reader and a bounded channel | 413 | 517 | 1,515 |
| single-queue | Same reader with larger queues | 416 | 521 | 1,548 |
| shared | Four readers on one socket | 440 | 502 | 1,223 |
| reuseport | Four sockets sharing a port | 356 | 619 | 3,603 |
| batch | Up to eight ready datagrams per receive | 575 | 531 | 440 |
| batch-queue | Same batch with larger queues | 386 | 655 | 499 |

The [repeated shutdown control](refactor-controls.json)
again covered all ten modes. The separate [grouped-send trial](../../s03/udp-compact-evaluation/README.md)
missed the low-load p99 limit in one schedule and missed the throughput
gain against doubled copy in both.

Linux reported 212,992 bytes in each direction by default and 425,984
after the larger request. Compare `batch` with `single` and `batch-queue`
with `single-queue` to hold channel and buffer costs constant. Four
reuse-port sockets also multiply aggregate queue space. A fixed source
flow may stay on one reader. A short batch is insufficient to evaluate
traffic distribution. No rate, NIC loss, CPU benefit or fallback on
unsupported hardware was inferred. The [startup and shutdown controls](controls.json)
rejected an unknown mode, held a cold request through process termination
in each mode, then verified an ordinary restart and answer on the same
port. Earlier [send batching](../../s03/udp-reply-evaluation/README.md)
and [observer saturation](../../s03/udp-shards-evaluation/README.md)
remain relevant when designing a dedicated run.

## Warm-cache repeat at `a6f57f7d`

The locked release stock binary from the third series also ran two
[UDP](udp/build-environment.json) and two [multi-transport](encrypted-and-tcp/build-environment.json)
checks. Each query type and source-selected view had 100 timed samples
per transport. All 4,000 samples retained both peer snapshots with zero
delta. Separate [UDP](udp/negative-control.txt) and [TCP](encrypted-and-tcp/negative-control.txt)
injections failed at sample 50. Run each of
[`check_warm_cache.py`](../../../tools/perf/check_warm_cache.py) and
[`check_warm_cache_transports.py`](../../../tools/perf/check_warm_cache_transports.py)
twice with the stock binary and `--queries 100` on fresh isolated loopback.
Use the pinned DoQ client environment for the second checker. Repeat with
`--inject-peer-query` to reproduce each rejection.

## Reproduction

Use a clean checkout, the [S00 development environment](../../s00/current/rebuild.json)
with its release assemblies and locally installed .NET SDK, locked Rust
dependencies and Linux user/network namespaces. Run from the repository
root with a new ignored output directory. Set `TDNS_REFERENCE_ROOT` to the
directory containing the pinned checkouts and SDK. Each command below
that sends DNS traffic uses fresh loopback with no external routes.

```sh
set -eu
export DOTNET_ROOT="$TDNS_REFERENCE_ROOT/dotnet"
export TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
isolated_q042() {
    timeout 240 unshare -Urn sh -ec 'ip link set lo up; exec python3 -Bu "$@"' sh "$@"
}
cargo +1.99.1 build --release --locked --offline -p tdnsd -p tdns-cache
bash tools/perf/q042/build_reference.sh
python3 -B tools/perf/q042/overlay.py .reference/q042-build
stock=target/release/tdnsd
experiment=.reference/q042-build/target/release/tdnsd
original=.reference/q042-original/Reference
isolated_q042 tools/perf/q042/diagnostic.py "$TDNS_STALE_PARENT_NETNS" .reference/q042-run \
  --stock "$stock" --experiment "$experiment" --original "$original"
isolated_q042 tools/perf/q042/controls.py "$experiment" > .reference/controls.json
for repeat in a b
do
    isolated_q042 tools/perf/q042/referral.py "$stock" "$original" > ".reference/referral-$repeat.jsonl"
    isolated_q042 tools/perf/q042/downstream.py "$stock" "$original" > ".reference/held-$repeat.json"
done
python3 -B tools/perf/q042/report.py .reference/q042-run \
  .reference/referral-a.jsonl .reference/referral-b.jsonl --output .reference/q042-summary.json
```

See the [scoped cache results](../../s05/RESOLVER-STALE-REFERRAL.md#downstream-cache-after-recovery)
for the distinction between an NS-only response and a late replacement.
The archived receiver comparisons used the earlier host without the
seven-second profile. A downstream replay was interrupted when the previous
binary moved during a rebuild. The complete repeat used the retained
`4e603328` binary and a fresh namespace. The partial run received no credit.
Expect a different managed host digest when rebuilding the current host.
