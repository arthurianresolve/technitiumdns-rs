# Bounded SIEVE under cache pressure

For `S05-CACHE-ADMISSION-001` (MI-030 and MI-069), the optional explicit
forwarder policy now clears at most 256 visit marks per admission. FIFO
remains the default. In the 16,384-entry case, the median paired p99 ratio
was **0.0244** against the [trial criterion](../../../tools/perf/README.md#sieve-pressure-trial)
of at most 0.50. Both SIEVE versions avoided repeat hot fills in every mix.

## What changed

The [cache](../../../crates/tdns-cache/src/lib.rs) walks insertion order
from the saved hand. A full lap evicts its starting entry. After 256
second chances, a cold entry at the hand can still be evicted. If the
hand points at a hot entry, the newest arrival is a fallback only if its
visit bit is clear and the scan has yet to wrap. This protects hot prefixes
during one-off bursts. Otherwise the first scanned entry leaves. The next
admission resumes at the saved position. Any further victims needed for
this admission follow FIFO. Large byte charges can still require many
removals, and expired or stale entries can still require reclamation.

The bound can change victim choice when many entries are hot. It can
remove a recent arrival before its first reuse. A hit still sets a visit
bit without reinserting the record or extending its lifetime. The
[reinsertion trial](../../../tools/perf/README.md#cache-recency-decision)
made 32,736 additional writes on a resident trace without saving a fill.
Its timing and workload are separate from this experiment.

## Method and results

The [retained samples](pressure.json) include all eight process outputs,
load averages, exit codes, compiler, lockfile, source, executable and
harness digests. A is `8c979694c19a07b9e204128550c8b15726cbe551`.
B is `7d5d2f89dcd7201ca430e58b6d8a79fca8b5cc06`. Clean Git archives of
the manifests, crates, vendor tree and performance tools isolated the two
builds. B and then A compiled in empty target directories with default
release features, locked offline Rust 1.99.1 and the same
[standalone harness](../../../tools/perf/sieve_pressure.rs). The exploratory
baseline pilot preceded the expanded 4,096 and 16,384-entry mixed traces
and supplied no paired samples.

The host ran Debian 13, Linux 6.12.122+deb13-cloud-amd64, x86-64 on an
AMD Ryzen 7 5800U with eight visible CPUs. Each process ran on CPU 7.
The host was shared and the power governor was unavailable. No builds
ran as part of this work during timing. All processes exited successfully
within 120 seconds. Source, library, harness and executable digests matched
before and after measurement.

Each timing covers expiry purge, stale reclamation and insertion inside
an uncontended standard mutex. Lookup marking and final checks run outside
the timer. Each entry costs 512 synthetic bytes. The eight-victim case
inserts a 4,096-byte answer. Every iteration checked the admitted answer,
survivor count, TTL, scope, byte limit and final expiry. Each process used
five warmups followed by 101 independent full caches per case.

Times are microseconds. Columns A and B give the median of four process
statistics. Ratios use the four individual **paired** p99 values.

| Initial state | Victims | A median | B median | A p99 | B p99 | Median B/A p99 | B/A range |
|---|---:|---:|---:|---:|---:|---:|---:|
| 64 visited | 1 | 1.798 | 1.228 | 2.815 | 1.578 | 0.583 | 0.331–0.976 |
| 1,024 visited | 1 | 32.692 | 2.560 | 55.587 | 3.598 | 0.066 | 0.059–0.312 |
| 16,384 visited | 1 | 829.301 | 13.466 | 1,164.696 | 28.355 | 0.024 | 0.008–0.088 |
| 4,096 visited | 8 | 146.557 | 4.724 | 181.940 | 12.109 | 0.069 | 0.006–0.092 |
| 1,024 unvisited | 1 | 1.413 | 1.442 | 4.990 | 2.876 | 0.648 | 0.066–2.686 |

The unvisited control had a slightly higher median and one slower p99
pair. Its spread prevents a reliable cold-path improvement claim. The
daemon uses a Tokio mutex. These measurements exclude queueing, contention
and network costs. Four pairs cannot establish production p99 or a worst
case. Representative load, dedicated-host qualification and independent
review remain open.

## Correctness and comparison

The [six focused regressions](../../../crates/tdns-cache/src/tests/sieve.rs)
ran against an isolated copy of A with only the test module added and
the proposed limit supplied as 256. Five failed. At 257 visited entries,
A cleared every mark. Under eight-victim byte pressure it left zero of
the expected eight marks. The other failures distinguished hand wrap,
the cold-tail fallback and a split budget across victims. The cursor
replacement and stale reclamation control passed on both versions.
All six passed on B along with the other 22 cache tests.

Each mix preloaded half the capacity with hot names and then interleaved
three hot lookups with one new name. The four sizes required 1,024,
16,384, 65,536 and 262,144 unique fills in each policy. FIFO repeated
736, 11,776, 47,104 and 188,416 hot fills respectively. Both SIEVE
versions repeated zero. The [release replay](../integrated-forwarder-7d5d2f89/README.md)
also verified actual UDP peer calls on the 64-entry trace.
[Technitium](../ETCHDNS-FORWARDING.md#s05-cache-admission-001) made
zero repeat hot queries and retained 1,056 entries before maintenance.
Its cache has no matched byte-budget or SIEVE switch. The admission
timing difference remains pending under `S05-CACHE-LIVE-EVICTION`.

Replay the committed samples and the functional regressions separately.

```sh
python3 -B tools/perf/check_sieve_pressure.py
cargo +1.99.1 test --locked --offline -p tdns-cache
```
