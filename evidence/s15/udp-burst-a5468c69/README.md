# S15-IO-001: Ready UDP bursts in the daemon

**Keep ordinary UDP in production. Test buffer reuse with ordinary sends before evaluating batching.** Two shared-host ready-burst series at `a5468c69` found no experimental mode that passed the local screen against stock in both series. The default-queue hybrid passed the screen against the experimental scalar control in both series, but that is not a stock comparison. The results are diagnostic only and receive no target-host qualification credit. Keep Q042 open.

The [ordinary-receive follow-up](REUSE.md) compared early release, copying into reusable storage and direct buffer handoff across short, padded and mixed profiles. Copy-pool passed all six initial comparisons against stock. Direct handoff passed five. In [two further mixed series](REUSE.md#allocator-sensitivity), copy-pool missed low-load p99 both times. Changing glibc's trim threshold in stock reproduced most of the saturation gain. Neither experiment qualifies a target host.

See the [Q042 decision](../../../technitiumdns-rs/Technitium-Rust-Authority-Checks.md#q042-socket-performance-and-optional-acceleration) and the [target-host qualification plan](../../performance/q042-qualification-plan.json).

## Paired results

Each cell reports the candidate's paired median change against its control in series A / B. Positive throughput is better; lower CPU per reply and p99 latency are better. The last column counts pairs, out of twelve, where the candidate lost more replies in any phase. Every reported extra loss occurred during overload. Unless the row names a doubled-queue mode, both candidates used the default queue.

| Candidate vs. control | Saturation replies/s | Saturation CPU/reply | Low-load CPU/reply | Low-load p99 | Pairs with extra loss |
|---|---:|---:|---:|---:|---:|
| Hybrid vs. stock | +97.08% / +64.08% | −44.99% / −41.53% | −4.18% / **+11.30%** | −18.17% / **+28.43%** | 0 / 0 |
| Hybrid vs. scalar | +86.61% / +68.73% | −41.99% / −40.16% | −2.36% / +3.65% | −10.96% / +0.13% | 0 / 0 |
| Single-owned vs. scalar | +76.74% / +66.51% | −43.29% / −41.30% | +3.63% / −5.46% | −4.27% / −2.24% | 1 / 0 |
| Copy vs. scalar | −0.43% / −3.55% | −0.48% / +0.54% | −4.15% / +4.74% | +13.54% / +28.57% | 7 / 4 |
| Owned vs. copy | +83.89% / +72.84% | −43.67% / −42.57% | +6.57% / −2.12% | +15.12% / −33.20% | 1 / 0 |
| Hybrid vs. single-owned | +6.40% / +6.28% | −0.63% / −2.75% | −4.72% / +4.36% | −14.02% / +20.15% | 7 / 6 |
| Grouped vs. owned | −14.99% / −20.21% | +9.01% / +11.92% | +5.61% / +9.92% | −13.00% / +10.04% | 8 / 9 |
| Poll vs. owned | −0.06% / −4.66% | +2.21% / +4.65% | +2.46% / +4.64% | +13.93% / −3.04% | 6 / 3 |
| Grouped-poll vs. owned | −19.44% / −16.40% | +12.44% / +11.06% | +22.89% / +15.72% | +12.02% / +7.14% | 10 / 10 |
| Hybrid-double vs. hybrid | −1.04% / −6.72% | +1.56% / +7.11% | +7.22% / +5.12% | −3.37% / +0.66% | 3 / 2 |

The local screen requires at least 5% median saturation-throughput improvement, no more than 5% median regression in low-load CPU per reply or p99, and no extra reply loss in any matched phase. The screen does not grant deployment approval. It treats overload as a delivered-reply comparison rather than a throughput-rate measurement because missing replies extend the observation window.

- **Buffer ownership is the strongest lead for a dedicated follow-up.** Single-receive buffer reuse reduced saturation CPU per reply by 43.29% and 41.30% against the experimental scalar control. The experiment changes allocation, copying, and buffer lifetime together, so it cannot assign the gain to one factor. Single-owned still failed the local screen against stock in both series: it lost 122 extra replies in one series-A pair, and its series-B low-load p99 increased by 17.78% against stock.
- **The hybrid warrants another controlled comparison.** It gained 6.40% and 6.28% in median saturation throughput over single-owned in the two series, but lost more replies in seven and six of twelve overload pairs. Against stock, its low-load CPU per reply rose 11.30% and p99 rose 28.43% in series B. Doubling the hybrid queue reduced saturation throughput by 1.04% and 6.72% while increasing median overload delivery by 16.49% and 10.12%. Some pairs still lost additional replies.
- **Grouped sends performed worse than ordinary sends in this workload.** At default capacity, grouped modes delivered 227,468 and 225,858 replies in 35,013 and 34,700 successful send calls. Their writers held handler admission slots while waiting for replies to group. Grouped modes recorded 20,478 and 20,950 global-limit rejections; the ordinary owned mode recorded none. Bounded polling did not recover grouped throughput or its loss deficit. The [S03-UDP-BATCH-008 follow-up](../../s03/udp-grouped64-evaluation/README.md) remains useful for queue sizing and separate listener and observer checks.

## Accounting and limits

| Series | Offered | Verified replies | Listener drops | Global-limit rejections | Observer drops |
|---|---:|---:|---:|---:|---:|
| [A records](run-0.json) · [comparison](summary-0.json) | 5,183,232 | 3,850,283 | 1,206,453 | 126,496 | 0 |
| [B records](run-1.json) · [comparison](summary-1.json) | 5,183,232 | 3,849,004 | 1,203,052 | 131,176 | 0 |

Each series contains 204 timed processes; together they contain 408. Every query outside the 8,192-query overload burst matched, no other phase round reached 100 ms, and no timed process hit the per-IP limit. Only grouped-send modes reached the global limit. In the separate ingress controls, every configuration matched 1,199 of 1,201 queries, with the two expected denials under held work and a successful recovery lookup.

Stock's median saturation rate changed from 24,160 to 32,208 replies/s between series A and B. Its median low-load p99 changed from 1,180 to 211 µs. CPU affinity did not isolate the cores from other jobs or control frequency. In series B, individual hybrid-to-stock p99 ratios ranged from 0.054 to 10.807. Even the scalar control's paired low-load CPU per reply increased by 7.71% against stock. These swings make small differences and cross-series comparisons unreliable.

Peak process RSS was 15,360 KiB for the hybrid in each series and 14,656 / 14,708 KiB for stock. These are whole-daemon high-water marks, not isolated receiver allocations.

For a [dedicated comparison](../../../tools/perf/Q042.md#prepare-a-dedicated-reference-comparison), compare stock, single receive with reusable buffers and ordinary sends, and the hybrid with ordinary replies under identical queue limits. Profile allocation and decode separately. Preserve the existing admission limits, and repeat mixed workloads, sustained-overload goodput, and recovery with external traffic and an independent observer. The six [target input groups](../../performance/q042-qualification-plan.json) and independent review remain outstanding for S15-IO-001 and S15-IO-002.

## Experimental design

The [development builder](../../../tools/perf/q042/burst_build.py) compiled stock `tdnsd` and a disposable instrumented copy from the same Git archive. The [receiver](../../../tools/perf/q042/burst.rs) targets one concrete IPv4 loopback listener on a current-thread runtime. It retains the [admission recheck](../UDP-ADMISSION-RECHECK.md), the 16-per-IP and 128-total limits, the normal handler, DNS encoder, and request deadline. Only the disposable copy reads the experiment settings; production code is unchanged.

| Mode | Receive path | Reply path |
|---|---|---|
| stock | Unmodified daemon | Ordinary |
| scalar | Ordinary receive and copy in the instrumented build | Ordinary |
| copy | Read up to eight ready datagrams, then copy payloads | Ordinary |
| single-owned | Ordinary receive into a transferable buffer | Ordinary |
| owned | Read up to eight ready datagrams into transferable buffers | Ordinary |
| hybrid | Single receive while idle, then drain ready batches | Ordinary |
| grouped | Same receive path as owned | Send up to eight completed replies per call |
| poll | Same receive path as owned with bounded speculative receives while idle | Ordinary |
| grouped-poll | Same receive path as poll | Same grouped writer |

Each instrumented mode also ran with a doubled receive queue. The default was 212,992 bytes and the doubled queue was 425,984 bytes; the queue belongs to one socket. The separate [64-queue adapter](../../s03/udp-grouped64-evaluation/README.md) used 26 MiB of nominal receive capacity and synthetic REFUSED echoes, so its percentages cannot be added to these daemon results.

Owned modes transfer the receive vector to the handler and return up to 128 buffers for reuse after successful decoding. Vectors that are not recycled drop normally. The grouped writer takes ready replies without a fill timer, and each handler holds its admission slot until acknowledgement or timeout. Poll modes reuse the [96 µs window and token bucket](../../../tools/transport/udp_poll.rs) after consecutive singleton reads; a window can expire while handlers run.

## Workload and interpretation

The [driver](../../../tools/perf/q042/burst_trial.py) first checks invalid startup, shutdown while an upstream reply is held, ordinary restart, and the [existing nine scenarios](../../../tools/perf/socket_trial.py). Every mode must pass authority, policy, warm-positive, cold, warm-negative, mixed, single-IP admission, distributed admission, and recovery checks. These controls run separately from timed series.

Each series has twelve matched blocks of seventeen fresh processes. Six mode rotations run forward and in reverse. CPU 2 sends and checks replies; CPU 3 serves DNS in a private loopback network namespace. Each process receives 25,408 local authoritative A questions across 64 client IPs, alternating 49-byte and 1,232-byte EDNS requests. The driver independently constructs each expected response, including ID, flags, TTL, address, and OPT. It checks the receiving client, connected source, exact bytes, duplicates, upstream silence, socket drops, and daemon counters.

| Phase | Traffic per process |
|---|---|
| Warm-up | Four bursts of 64 |
| Low | 512 sequential queries |
| Saturation | 256 bursts of 64, draining each before the next |
| Overload | 8,192 queries in one unpaced burst, then a 100 ms receive window |
| Recovery | 64 sequential queries |

The [offline comparator](../../../tools/perf/q042/burst_report.py) uses paired median saturation rate of correct replies, low-load nearest-rank p99, and low-load process CPU nanoseconds per reply. It evaluates unrounded ratios and rejects observer drops. Each ratio summary records the minimum, third ordered ratio, median, tenth ordered ratio, and maximum across twelve pairs. The middle bounds would give a 96.14% sign interval for independent continuous samples; adjacent runs shared CPU contention, so treat those bounds as descriptive. The additional saturation CPU-per-reply calculation helps explain the results. The generator and observer share a CPU, so measured timings include their work.

An initial pilot informed the single-owned and hybrid controls. A first attempt using a 100 ms timeout in every phase stopped after 167 processes at zero-based pair 9 in hybrid mode. Its check rejected ID 6080 without distinguishing late delivery, duplication, client identity, or byte mismatch; the cause remains unresolved. The revised driver checks those conditions separately, allows two seconds for smaller batches to match `socket_trial.batch`, and counts rounds taking at least 100 ms outside overload. The pilot and interrupted attempt receive no comparison credit.

## Reproduction

For new measurements, use checkout `a5468c696506856209f9092b46885179f183e512` with the linked `burst*` tools copied in. The builder archives that checkout's `HEAD`. Both builds used locked offline Rust 1.99.1 release dependencies, six Cargo jobs, incremental compilation, and no custom Rust flags. Use an empty private output location with enough space for the archive and builds. Keep traffic and temporary logs private.

```sh
export CARGO_BUILD_JOBS=6 CARGO_INCREMENTAL=1
mkdir -p .reference
work="$PWD/.reference/udp-burst"
python3 -B tools/perf/q042/burst_build.py "$work"
export TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
for series in 0 1; do
    unshare -Urn sh -ec 'ip link set lo up; exec taskset -c 2,3 python3 -B "$@"' sh \
        tools/perf/q042/burst_trial.py "$work" "$work/run-$series"
    python3 -B tools/perf/q042/burst_report.py "$work/run-$series/capture.json"
done
```

Recheck both archived series in the checkout containing these records without building or sending traffic:

```sh
python3 -B -m unittest discover -s tools/perf -p 'test_q042_burst.py'
```
