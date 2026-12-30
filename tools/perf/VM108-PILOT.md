# VM108 pilot for Q042 and S15-IO-001

Use VM108 to find a repeatable local load for ordinary sockets. Start at
**500 queries/s** and increase to the rates below. These are proposed
settings for a future paced comparison. The [mixed-TTL cache replay](../../evidence/s15/VM108-CACHE-QUALIFICATION-PLAN.md)
answers a separate eviction question. Neither workload provides independent
network observations or target-host qualification.

The [comparative benchmark](Q042.md#prepare-a-comparative-benchmark)
uses these rates as starting estimates. It requires a reserved window,
an external generator, five pairs and 120-second target phases. Keep
the 60-second loopback pilot and its twelve pairs separate.

## How the rates were chosen

The [first paired run](../../evidence/s15/q042-22f5589d/summary.json) and
[admission-fix replay](../../evidence/s15/q042-7212323b/summary.json) each
alternated five pairs of Technitium and stock Rust processes. Each cell below
is the median of five short batches, in correct replies per second. Each batch
contained 16 groups of eight queries. The timings include the driver and
synthetic upstream. These batches give little information about sustained load.

| UDP workload | Technitium 22f5589d | Rust 22f5589d | Technitium 7212323b | Rust 7212323b | Proposed queries/s |
|---|---:|---:|---:|---:|---:|
| Warm positive | 13,485 | 17,417 | 17,181 | 22,478 | 5,000 |
| Warm NXDOMAIN | 15,601 | 14,709 | 19,539 | 21,754 | 5,000 |
| Distinct cold names | 3,692 | 8,932 | 4,510 | 11,653 | 1,000 |
| Historical mixed | 5,416 | 15,175 | 8,373 | 21,689 | 2,000 |

Run `python3 -B tools/perf/q042_vm108.py` to verify the pinned archive,
inspect each range and reproduce this table. For each workload, take half
the smallest of the four medians and round down to a 1, 2 or 5 step times
a power of ten. This leaves headroom for contention while keeping both
implementations on the same offered schedule. The first Technitium warm
series dipped to 2,694 replies/s in one run. Even a 5,000 queries/s
pilot can lose replies. Keep those observations.

The [historical mix](q042/schedule.py) repeats two warm positives, one
warm NXDOMAIN and one distinct miss per four queries, in the recorded
order. It requires 32 upstream queries per 128 replies. The deployment
mix instead gives 20% each to authority, policy, warm positive, warm
NXDOMAIN and cold misses. Start the new mix, authority and policy at
1,000 queries/s as exploratory rows. There is no matched Technitium and
stock Rust rate in these archives for those rows.

## Expected work in one 60-second target phase

The estimator calculates these counts from the request order and proposed
rates. They exclude priming, overload and the final recovery lookup.

| Workload | Offered queries | Correct replies | Upstream queries |
|---|---:|---:|---:|
| Warm positive | 300,000 | 300,000 | 0 |
| Warm NXDOMAIN | 300,000 | 300,000 | 0 |
| Distinct cold names | 60,000 | 60,000 | 60,000 |
| Historical mixed | 120,000 | 120,000 | 30,000 |

Preserve the [eight loopback clients](q042/diagnostic.py) and the
100,000-entry limit on both explicit forwarders. Give each workload a
fresh process. Use a unique name for every miss, even across DNS ID wraps.
Match replies by client, ID and question. Keep IDs unique among outstanding
queries on each socket. Adapt the [two-second batch deadline](socket_trial.py)
to a two-second deadline per send and count late replies separately. Pace
from the planned send times so a slow reply cannot reduce the offered load.

The [historical Technitium host](q042/Reference/Program.cs) disables
blocking, prefetch, stale answers and DNSSEC validation. Preserve those
settings for the four forwarding rows. Confirm matching zones and enabled
policy rules separately before comparing authority, policy or the new mix.

## Concurrency controls from dnsdist and Unbound

The [three-pass DNSCrypt comparison](../../evidence/dnscrypt/benchmark.jsonl)
used [a 300 ms deadline](../transport/dnscrypt/cmd/reference/main.go)
and one source address. At four and eight workers, tdnsd, dnsdist and
Unbound each completed all 2,400 requests per worker setting and transport.
At 32 workers tdnsd lost 48 of 768 UDP and 54 of 768 TCP requests, while
both peers completed all 768 on each transport. The burst exceeded
[tdnsd's 16-slot per-source limit](../../evidence/dnscrypt/REVIEW.md#paired-rust-replay).

For a separate concurrency check, use 800 requests each at four and eight
workers, then 256 at 32 and 150 sequential recovery requests. Hold the
source address fixed and record refusals and timeouts separately. Keep
these counts out of the paced eight-client comparison. The encrypted
trial used different server internals and cannot set ordinary UDP rates.

## What to keep fixed

| Prior evidence | Implication for this pilot |
|---|---|
| [ISC's BIND resolver tests](https://www.isc.org/blogs/bind-resolver-performance-july-2021/) preserve request timing, start fresh resolvers and check response codes. [DNS Shotgun](https://en.blog.nic.cz/2021/02/16/introducing-dns-shotgun/) also models connections per client. | Use identical synthetic names, send times, TTLs and client identities in each pair. Start with an empty cache. Prime only the warm names. Separate new connections from reused ones when extending to TCP or TLS. |
| [Knot DNS's 100 GbE benchmark](https://www.knot-dns.cz/benchmark-100G/) uses two hosts, 127 server threads and 15-second UDP or 60-second TCP rate steps. | Use 15-second UDP steps for calibration only. VM108 has eight available logical CPUs and loopback traffic. Use CPU 7 for the daemon and CPU 6 for the generator, record affinity and keep the peer off both. Do not extrapolate throughput from the 100 GbE setup. |
| [Technitium's socket settings](Q042.md#which-result-answers-which-question) request 2 MiB buffers. [Unbound's tuning guide](https://unbound.docs.nlnetlabs.nl/en/latest/topics/core/performance.html) describes 4–8 MiB receive buffers and OS caps. | Record the requested and effective buffer sizes for each process. VM108 reported 212,992-byte receive and send ceilings. Preserve host defaults. Treat buffer tuning, worker count and reuse-port changes as separate experiments. |
| [Local packet-size trials](../../evidence/s15/udp-burst-a5468c69/LATENCY.md) found different p99 and loss outcomes for fixed and mixed sizes. | Repeat 49-byte, 1,232-byte and mixed request sizes separately. Keep the allocator, daemon configuration and release build flags fixed. |

## Provisional local budgets

These thresholds flag a run for investigation. Keep every flagged sample.
Use the same thresholds for both implementations.

| Metric | Proposed threshold | Basis |
|---|---:|---|
| Warm low-load p99 | 2 ms | Existing reference proposal. Some earlier batches exceeded it. |
| Cold and historical mixed p99 | 20 ms | Above the worst per-batch p99 of 14.491 ms for cold and 17.206 ms for mixed. |
| Low and target CPU | 80% of one assigned daemon CPU | Matches the proposed reference fraction. At 5,000 replies/s this allows 160,000 CPU ns per reply. Normalize against actual goodput. |
| Peak process RSS | 128 MiB | The largest paired process sample was 75 MiB. This is a small-cache diagnostic threshold. Record actual occupancy and flag unbounded growth separately. |
| Recovery | 5 s | Existing reference proposal, followed by a successful cold lookup and cleanup. |
| Wrong or duplicate replies | Zero throughout | Check every reply, including overload and recovery. |
| Lost replies | Zero outside overload | Report overload loss per pair and reject any observer loss. |

## Proposed measurement and stop rules

1. Use isolated loopback, a synthetic authority and a pinned release build for each role. Record CPU contention and available memory. Verify IDs, questions, RCODEs, answers, TTLs and upstream work. Keep the one-client 15/16/17 and ten-client 127/128/129 admission controls separate from steady traffic.
2. Run a separate paced pilot at 500, 1,000, 2,000, 5,000, 10,000, 20,000 and 50,000 queries/s. Stop escalation at the first missed reply deadline or generator shortfall. Record the full offered and received counts. For each workload predeclare a common overload step above its target only if the generator sustains that rate. The unpaced 8,192-query burst cannot establish such a rate.
3. Once calibrated, freeze 12 alternating pairs. Run warm-up for 10 seconds and low load for 30 seconds, both at 500 queries/s. Follow with 60 seconds at the proposed rate, 30 seconds of overload and 30 seconds of recovery at 500 queries/s. Use effective positive and negative TTLs of at least 300 seconds for primed names. Record evictions, unexpected refetches and the result of a final cold lookup. Keep all runs, including slow or incomplete ones.
4. Apply the provisional budgets per workload. Record CPU ns per correct reply, peak RSS and per-stage loss. Keep warm, cold and mixed p99 separate. The 100,000-entry reference workload needs its own memory assessment.
5. Report paired medians and the third and tenth ordered ratios, together with all losses and observed variability. For a subsequent Rust socket optimization, retain the project's 5% throughput gain and 5% low-load CPU and p99 regression limits. Comparing different implementations does not decide whether a Rust optimization clears those limits.

The [dedicated reference proposal](Q042.md#prepare-a-dedicated-reference-comparison)
retains its 100,000 warm and 5,000 mixed queries/s targets. Leave deployment
limits unset until they are agreed. A deployment comparison also needs matched
builds, a declared host and workload, an independent generator and observer,
NIC drop accounting and independent review.
