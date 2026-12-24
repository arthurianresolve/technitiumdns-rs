# Bounded UDP adapter evaluation

`S03-UDP-BATCH-001` was evaluated on 24 December 2026. **Keep the daemon's
existing UDP path.** No variant met the predeclared 5% paired median saturation
throughput threshold together with the other conditions. This completes the
bounded prototype evaluation, not a production optimization or S03 acceptance.

The [reply batching follow-up](../udp-reply-evaluation/README.md) tests
in-place echoes, reusable metadata and grouped sends across 120 processes.
Neither CPU allocation met all adoption conditions.

## Contract and method

The [development example](../../../crates/tdns-transport/examples/udp_batch_trial.rs)
uses safe nix APIs for `recvmsg` or nonblocking `recvmmsg`, capped at 16
datagrams. Both variants have the same 16-packet scheduling budget and use the
existing destination-aware send adapter. Fresh payload copies and one reusable
payload buffer form a four-variant experiment. There are no new dependencies,
unsafe blocks, daemon flags or changes to production receive behavior.

The fixed [driver](../../../tools/transport/evaluate_udp_batch.py) runs six fresh
processes per variant, in three balanced forward/reverse blocks. Each forward
half pairs with its preceding baseline, and each reverse half with its following
baseline. Retain all six ratios. Each process receives the same byte-defined
mixture of small and 1,232-byte DNS-shaped frames from nine loopback addresses
to two wildcard destinations. The response is a fixed REFUSED-shaped echo,
independently constructed by the driver. This is an adapter workload, not full
DNS dispatch or a reference-equivalence claim.

After malformed-packet controls and 32 warm-up messages, each run offers 128
sequential messages, 32 bursts of 256, one burst of 8,192, and 32 sequential
recovery messages. Reply IDs, payloads, client sockets, source addresses and
ports must match. Duplicates, strays and wrong bytes are failures. Missing
replies are retained as loss. Low load and recovery require zero loss. A finite
quiet tail detects duplicates. The three malformed frames must receive no
reply and increment the probe's rejection count exactly three times.

The [report](report.json) records the source parent `6c48161d`, dirty paths,
exact adapter/driver/lockfile hashes, binary identity, Rust 1.99.1, release build
command, affinity and environment. The full commit is in the report. Runs used
a fresh user/network namespace containing only loopback, two fixed allowed
CPUs, one process at a time, after compilation completed. This shared host's
clock, power policy and unrelated workload were not controlled. Process CPU
uses 100 Hz ticks, giving 10 ms resolution. VmHWM includes startup and adapter
memory. Latency and throughput include generator costs. No external server or
network was used.

## Observations

All 24 processes exited zero and passed response-identity, malformed-input and
recovery checks. Each variant has six samples; these descriptive ranges are not
confidence intervals. The [summary](summary.json) retains the six paired ratios,
loss deltas, medians and ranges.

| Variant | Median saturation replies/s | Paired median throughput ratio | Median receive calls | Payload buffer constructions, median | Median peak RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| recvmsg + copy | 99,463 | baseline | 16,120 | 15,920 | 2,366 |
| recvmmsg + copy | 101,825 | 1.018 | 2,394.5 | 16,592 | 2,554 |
| recvmsg + reuse | 97,861 | 0.981 | 16,124.5 | 2 | 2,454 |
| recvmmsg + reuse | 102,241 | 1.031 | 2,657.5 | 17 | 2,456 |

Receive calls count every attempted `recvmsg`/`recvmmsg`, including EAGAIN,
controls and shutdown; send syscalls are unchanged. Payload constructions count
the explicit vectors at the instrumented sites, including receive storage and
the reusable payload. They exclude ancillary buffers, library/runtime and all
other heap allocations. They are not whole-process allocator measurements.

Combined batching/reuse had paired median ratios of 1.031 for saturation
throughput, 0.860 for low-load p99 latency and 0.889 for CPU. It missed the
required 1.05 throughput ratio. The reuse-only pooled median low-load p99 was
5.2% higher, while its paired median ratio was 0.989; the distinction matters
and neither result is a daemon latency claim. One recvmmsg/copy sample lost
123 saturation replies; one recvmsg/reuse sample lost 121. Keep those samples.
No baseline or combined sample lost saturation replies. Overload lost
5,789–5,803 replies per process across variants. Peer reply counters distinguish
server processing from client-observed receipt; this generator/queue workload
does not attribute all loss to the receiver or predict NIC behavior.

An initial pilot yielded after every receive call, penalizing the unbatched
variant with a different scheduling budget. Its apparent large advantage is
invalid for comparison. The corrected trial above gives both variants the same
packet budget. The pilot and its logs remain ignored under `.reference`; no
pilot performance figure is credited here.

## Disposition and checks

Batching reduces receive calls in this prototype, and reuse removes most
instrumented payload constructions. Neither justifies production adoption on
the tested operational threshold. Defer integration. A later proposal needs
full daemon workloads and allocator profiling, concurrent handlers and bounded
buffer return on cancellation, deadline and shutdown, overload fairness,
multi-interface IPv4/IPv6 pktinfo and repeated link-local addresses, listener
policy isolation, counters and cross-platform fallback. Keep those obligations
separate from this experiment and from MC/DC. No speed ranking against OxiDNS
or another DNS implementation is established.

```sh
cargo +1.99.1 build -p tdns-transport --example udp_batch_trial --release --locked --offline
python3 tools/transport/evaluate_udp_batch.py --self-test
# In a fresh loopback-only network namespace, with fixed CPU affinity:
python3 tools/transport/evaluate_udp_batch.py --binary target/release/examples/udp_batch_trial --output NEW_REPORT.json
python3 tools/transport/verify_udp_batch.py evidence/s03/udp-batch-evaluation/report.json
```

The verifier checks complete order/samples, exact source hashes, finite timing,
integer measurements, independent response counts, resource bounds and explicit
experimental status. Its 14 mutation controls reject missing samples, boolean
metadata, wrong order/identity/counts, invalid timings, changed source and
fabricated approval. The driver has seven offline response-observer controls.
These are checker qualifications within the stated scope; independent review
and release acceptance remain open.
