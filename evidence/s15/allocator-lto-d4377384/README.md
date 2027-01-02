# Daemon allocator and LTO comparison

**S15 · Q042 · S15-IO-001 · MI-074**

**Keep both changes opt-in.** In two series, mimalloc with fat LTO served
95.26% and 96.78% more verified replies per second on mixed authoritative
UDP bursts than stock. Daemon CPU per saturated reply fell 49.65% and
50.51%. This combination missed the no-extra-loss rule in series 2, block
10. It returned 217 of 8,192 overload replies while stock returned 1,181.
That block remains in the results.

The `no-thp-lto` build had no extra loss against stock across all 72
comparisons. It missed the low-load p99 limit in the first mixed series
with a 7.23% increase. Each combined build passed five of six local
screens including the post-idle checks. No alternative passed all six.
Repeat both combinations on a reserved host with an external generator
before considering a change to the default.

## Mixed authoritative UDP

Each cell gives the median from series 1 / series 2. CPU is daemon time
per verified reply at saturation. The changes above use paired ratios and
can differ from ratios of the absolute medians.

| Build | Replies/s | CPU μs | Low-load p99 μs | Idle anonymous MiB |
|---|---:|---:|---:|---:|
| Stock | 43,830 / 43,923 | 22.66 / 22.72 | 101.11 / 100.77 | 1.85 / 1.85 |
| mimalloc | 75,729 / 76,107 | 12.81 / 12.72 | 110.50 / 102.73 | 10.94 / 8.23 |
| mimalloc with `no_thp` | 75,111 / 75,622 | 12.91 / 12.81 | 105.97 / 104.90 | 9.94 / 6.77 |
| Fat LTO | 48,255 / 48,738 | 20.61 / 20.44 | 96.29 / 90.58 | 1.55 / 1.55 |
| mimalloc and fat LTO | 86,257 / 86,556 | 11.27 / 11.24 | 94.22 / 91.68 | 10.63 / 8.92 |
| mimalloc with `no_thp` and fat LTO | 86,452 / 86,905 | 11.25 / 11.17 | 101.61 / 104.93 | 10.63 / 8.65 |

The two combined builds differed by about 1% in paired median throughput.
With fat LTO, the `no_thp` build still showed up to 10 MiB of idle
anonymous huge pages under this kernel policy. The system allocator builds
showed zero. The first mixed series had a low-load p99 ratio as high as
22.47× for mimalloc with LTO. Shared-host outliers limit precision.

Across 432 timed processes all 9,206,784 replies outside deliberate
overload matched. During overload, 821,510 of 3,538,944 replies arrived.
The remaining 2,717,434 were listener drops. Observer drops and daemon
admission denials were zero throughout these timed phases.

## Resolver and encrypted traffic

The large burst gain did not generalize to the other workloads. For
mimalloc with LTO, median paired elapsed time for warm UDP cache hits
changed by +3.66% and −6.44%. The short cold resolver batches took 7.07%
and 12.32% less time. These use a local controlled peer and exclude the
latency of Internet recursion.

All 36,864 warm DoH replies matched across 144 connections, with only
the two priming queries per connection reaching the peer. The driver
alternated positive and negative GET requests, checked the HTTP version
and status, verified each DNS reply and excluded both priming transfers.
For mimalloc with fat LTO, the sum of curl transfer times per connection
fell by a paired median of 5.45% for HTTP/2 and 3.79% for HTTP/3. These
are sequential client timings on reused connections.

For DNSCrypt, each optimized build ran six alternating pairs against its
own stock control with DNSCrypt enabled. Each process issued 2,546 queries
over one transport. At one warm client, mimalloc with fat LTO changed
throughput by −0.32% over UDP and +0.19% over TCP. At eight TCP clients it
lost four replies versus one for stock. Loss was substantial for every
build at 32 TCP clients. The driver recorded EOF and reset errors on TCP
and timeouts on UDP. All recovery queries succeeded.

| DNSCrypt candidate | UDP burst losses, stock / candidate | TCP burst losses, stock / candidate |
|---|---:|---:|
| mimalloc and fat LTO | 4 / 0 | 933 / 895 |
| mimalloc with `no_thp` and fat LTO | 16 / 6 | 914 / 893 |

Each loss count is out of 1,536 requests. The two comparisons ran at
different times. Compare each candidate only to its own matched control.
The [DNSCrypt procedure](../../../tools/perf/Q042.md#dnscrypt-transport-comparison)
uses a separate Go client on CPUs 2–3 and a Rust daemon on CPUs 4–5.

## Callgrind instruction attribution

The opt-in [Callgrind diagnostic](../../../tools/perf/Q042.md#callgrind-instruction-attribution)
compared the same six build recipes at pushed source commit `29b32a28`.
It ran six rotated pairs, 36 fresh daemons and 55,296 verified warm replies
across positive, negative and alternating profiles. Each process made one
upstream request for each name during priming, then zero upstream requests
during its measured profiles. Every timed reply passed the independent DNS
answer checks.

| Build | Positive `Ir` / stock | Negative `Ir` / stock | Mixed `Ir` / stock |
|---|---:|---:|---:|
| Stock | 1.00000 | 1.00000 | 1.00000 |
| mimalloc | 0.99532 | 0.99046 | 0.99280 |
| no-THP mimalloc | 0.99526 | 0.99046 | 0.99279 |
| Fat LTO | 1.32596 | 1.31471 | 1.32016 |
| mimalloc and fat LTO | 1.67389 | 1.64816 | 1.66072 |
| no-THP mimalloc and fat LTO | 1.67389 | 1.64814 | 1.66071 |

These are paired medians of user-space Callgrind instruction references per
verified reply. The allocator-only builds used about 0.5–1.0% fewer `Ir`
references than stock. LTO builds used 31–33% more, and the two combined
builds used 65–67% more. The [summary CSV](callgrind-summary.csv) retains the
min, median and max across all six pairs. The [provenance record](callgrind-provenance.json)
binds the source, lockfile, toolchain, six executable digests, host, command,
capture time and private raw-artifact hashes.

The query-phase Callgrind statistics snapshots differed from their dumped
profile totals by at most 933 instructions. Control snapshots differed by at
most 926. Cache and branch simulation were disabled. This attribution result
does not establish native latency or throughput; the Callgrind builds were
instrumented and Q042 still has zero target-host qualification credit. It
does show that the measured mixed-UDP throughput gain did not come from fewer
user-space instruction references per cache-hit reply. Keep the allocator
and LTO choices opt-in pending the native Q042 gates.

Raw Callgrind parts, logs and per-run counters remain in the ignored local
`.reference` directory. They were checked against this summary and their
source-bound manifest before the summary was recorded.

## Reading the results

- [Builds, workload digests and capture identities](identity.json) bind the
  comparison to the candidate source. The commit identifies its base. The
  runtime digest also includes the local changes. Each recipe has a distinct
  executable. Rust and Cargo were pinned to 1.99.1.
- [Absolute medians](medians.csv) give per-build values, including saturated
  verified replies/s, CPU per reply, latency and the observed idle huge-page
  range in KiB. Loss columns are totals. The peak comes from the kernel's
  high-water mark and idle memory from `smaps_rollup`.
- [Paired contrasts](contrasts.csv) divide each candidate metric by the
  baseline in the same block before taking the median. Ratios are
  dimensionless, including columns named after nanosecond counters.
  `cpu_ns` and `p99_ns` refer to low load. The local screen requires at least
  1.05× throughput, at most 1.05× low-load CPU and p99 and zero extra loss
  in every pair. Post-idle CPU and p99 have a separate 1.05× limit.
- [Loss comparisons](losses.csv) list every phase in which the first build
  lost more replies than the second. A packet can contribute to several
  contrasts. Use [phase totals](counts.csv) for actual loss. Block and series
  numbers in the tables start at one.
- [Ingress](ingress.csv) and [persistent DoH](doh.csv) show median paired
  elapsed-time ratios against stock. Lower values are faster. [DNSCrypt](dnscrypt.csv)
  gives separate throughput and p95 ratios and loss counts for each phase.
- [Callgrind instruction counts](callgrind-summary.csv) report paired
`Ir` references per verified reply separately from native performance.

## Scope and method

This local build used `dev` at `d43773844af58f5ae7bd02bf83ca71521d2a8819`
plus the uncommitted MI-074 changes to both Cargo manifests, the lockfile
and `crates/tdnsd/src/main.rs`. All six recipes used that same source.
The [original comparison](../allocator-lto-32c3731b/README.md) used a
separate experimental patch. Results from the two studies stay separate.

The [reproduction guide](../../../tools/perf/Q042.md#compare-allocator-and-lto-builds)
lists the build commands, order and checks. The host was a shared x86-64
Linux VM reporting an AMD Ryzen 7 5800U. CPU frequency and outside load
were uncontrolled. The timed UDP generator used logical CPU 2 and the
daemon CPU 3 in a network namespace with only loopback. Compilation,
profiling and other benchmark runs were excluded from the timing window.
The kernel's transparent huge page policy was `always`.

Each series used 12 balanced blocks, each with a fresh process for every
combination of six builds and three packet profiles. The 49-byte and
1,232-byte synthetic A queries have the same expected answer. The mixed
profile interleaves both sizes. Each process ran 256 warm-ups, 512 sequential
queries, 256 bursts of 64, one 8,192-packet overload burst, 64 recovery
queries, a 500 ms idle interval and 4,096 more sequential queries. Every
received packet had to match independently constructed bytes at the
expected client. The overload window measures delivery during a burst.
It cannot establish a sustainable request rate.

Short ingress trials used a separate process per build and block on CPU 2.
The client and synthetic peer shared that CPU with the daemon. Each of six
regular scenarios sent 16 batches of eight. Cold queries exercised the
configured resolver against a local peer. The two admission controls allowed
16 requests from one client and 128 overall, followed by a recovery request.
Before timing, the driver checked datagram size boundaries, pending shutdown
and 1,024 warm answers while it held and released 16 upstream requests per
build and series. The 144 ingress processes returned 172,656 verified replies
from 172,944 requests and made 85,104 expected peer queries. All 288
unanswered requests occurred at the two intentional admission boundaries.
These counts and the held-request checks are outside the timed UDP totals.

No production, external DNS or Technitium reference traffic ran. Host
reservation, external generation, independent accounting, agreed service
limits and independent review remain outstanding. Q042 stays open with zero
deployment qualification credit.

## Verification and open evidence

The locked MSRV workspace build, tests, formatting and Clippy passed. The
opt-in daemon tests, DNSCrypt integration selection and optimized profile
check passed. Cargo's normal dependency tree excluded mimalloc for stock.
The cached advisory database reported zero known vulnerabilities.

The [freshness check](../../../tools/reference/evidence_freshness.py)
flagged 35 of 37 campaigns at the base revision. It flagged two more with
these edits. The Q042 turn diagnostic includes the edited guide as an
input. Its seven offline tests passed. The S03 UDP destination campaign
includes the changed Cargo and daemon files.

The separate [Q046 source check](../../../tools/reference/verify_q046_current.py)
rejected reuse of the old captures at the changed root manifest. A private
clone pinned the same four changed runtime files at local verification
commit `89118ba99bd292313520474b43451324d4ad9eec`. Two new default-feature
Q046 captures matched both retained reference cohorts for the configured
UDP, DoT, iterative and deadline checks. The verifier rejected 67 candidate
and 14 original negative controls. The isolated nightly S03 release
capture and replay observed both wildcard and concrete paths twice at
D01–D03. Independent review remains pending and these checks earn no
MC/DC credit. They leave the registered baselines unchanged. A committed
candidate still needs source-bound evidence and review.
