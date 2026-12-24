# UDP receive and reply batching

**Keep the existing daemon path.** On 24 December 2026 no combination in
`S03-UDP-BATCH-002` met the 5% paired throughput threshold and the latency,
CPU and loss conditions together. The [earlier 3.1% result](../udp-batch-evaluation/README.md)
already included receive batching and payload reuse. It was specific to that
experiment. These fresh comparisons each use their own baseline. The
[concurrent receiver trials](CONCURRENT.md) subsequently exceeded the speed
threshold in some modes but still failed the paired loss condition.

## What changed

The [development adapter](../../../tools/transport/udp-reply-trial/src/main.rs)
uses the original [workload and observer](../../../tools/transport/evaluate_udp_batch.py).
Every mode shares one optimized Linux x86_64 binary, the same IPv4 metadata
decoder, a budget of 16 packets per turn, no wait to fill a batch and a
private loopback namespace. The first three modes use the production
destination-aware send adapter. The last two reuse preallocated send headers.

| Mode | Receive and payload | Reply |
|---|---|---|
| copy | recvmsg, fresh copy | sendmsg |
| reuse | recvmmsg, copy into one reusable vector | sendmsg |
| in-place | recvmmsg, edit the received echo directly | sendmsg |
| single | same in-place edit | sendmmsg, one datagram per call |
| grouped | same in-place edit | sendmmsg, group ready replies by local address |

The locked nix 0.30.1 API shares ancillary data across a send call.
[Grouping](../../../tools/transport/udp-reply-trial/src/reply.rs) keeps the
payload and peer together, preserves order within a source and flushes each
source separately. Each complete prefix advances once after a partial send.
An independent startup socket initializes all header address slots before
the nix result iterator reads them. This runs for all modes before readiness.
The single mode isolates the switch to preallocated sendmmsg with one
datagram. The grouped mode then varies the number submitted per call.

## Results with sequential sending and receipt

The [shared CPU run](shared.json) at `39ddadbd` let both processes use CPUs
0 and 1. The [separate CPU run](separate.json) at `92699ad4` pinned the
driver to 0 and the adapter to 1 after the first run exposed variable loss.
Both used executable SHA-256
`736d43a5ed1217427175594eade1d95437e73d9e1858c207a0c54851a14e81a9`.
The [summary](summary.json) retains ranges, loss totals and decisions.

Each run used six rotated forward/reverse blocks. Each half compares four
candidates with its own baseline. Keep all twelve paired ratios per candidate.
Require median saturation throughput at least 1.05, low-load p99 and process
CPU each at most 1.05, and no loss increase in any paired phase. The last
column is the largest increase across individual pairs and phases.

| CPU allocation | Mode | Median replies/s | Throughput ratio | Low p99 ratio | CPU ratio | Worst extra loss |
|---|---|---:|---:|---:|---:|---:|
| Shared | copy | 92,013 | baseline | — | — | — |
| Shared | reuse | 43,362 | 0.7061 | 0.7594 | 0.9000 | 1,548 |
| Shared | in-place | 91,345 | 0.9874 | 0.9281 | 1.0000 | 1,229 |
| Shared | single | 90,915 | 0.9658 | 0.9051 | 0.9545 | 346 |
| Shared | grouped | 91,626 | 0.9225 | 0.8782 | 0.9000 | 750 |
| Separate | copy | 78,226 | baseline | — | — | — |
| Separate | reuse | 77,755 | 0.9857 | 1.1859 | 0.9615 | 1,027 |
| Separate | in-place | 78,233 | 1.0394 | 0.9261 | 0.9167 | 5 |
| Separate | single | 77,063 | 0.9928 | 1.0023 | 1.0000 | 0 |
| Separate | grouped | 77,353 | 1.0135 | 1.0899 | 0.9091 | 767 |

The paired median differs from the ratio of pooled medians. With separate
CPUs the in-place throughput ratios ranged from 0.897 to 1.122. Both it and
the baseline had zero saturation loss. One in-place process lost five extra
overload replies. Grouping reduced median send attempts from 16,576 in single
mode to 10,903, but two grouped trials lost 39 and 767 saturation replies.
The counters cover all phases. For sendmsg they count completed adapter
calls, and for sendmmsg they count explicit attempts including retries.
Neither constitutes whole-process syscall or allocator profiling.

## Where replies went

The [separate CPU observer](../../../tools/transport/udp_affinity_trial.py)
read Linux UDP counters before and after each process. All 60 receive-buffer
error deltas matched the corresponding total client loss. Other tracked
errors were zero. Across 349,893 missing replies, the adapter sent 346,180
that clients did not receive and 3,713 queries lacked a corresponding send.
This accounting uses the complete run, including overload. It cannot locate
individual drops by phase or socket. The shared CPU run lacks kernel deltas.

The driver sends a whole burst before draining nine client sockets.
The 8,192-message overload burst predominantly measures client queue limits.
The 100 ms response window amplifies the cost of saturation loss. All 120
processes passed the byte, peer, source, duplicate, malformed and recovery
checks and exited zero. Every run included 32 warm-up frames, 128 sequential
requests, 32 bursts of 256, one burst of 8,192 and 32 recovery requests.
The pilot runs are excluded from both fixed schedules.

This shared host had uncontrolled background load, clock and power policy.
Timing includes Python generation and receipt. CPU sampling uses 10 ms ticks.
These descriptive samples cannot establish a daemon or NIC speedup. A
separate [follow-up](CONCURRENT.md) drains clients concurrently and separates
client and server queue drops with fresh controls. The echo can reuse its input in place.
Real handlers need independent reply storage and bounded ownership across
concurrency, deadlines, cancellation and shutdown. Multi-interface IPv6
scope, listener policy, admission fairness, counters and fallback paths
still need validation before any production change. Q045 and MC/DC remain open.

## Reproduction

From a clean checkout with Linux user/network namespaces, CPUs 0 and 1,
Python 3.13 and the locked Rust 1.99.1 dependencies available offline, run
the following commands in order. The second collector requires the exact
original binary. Keep raw trial outputs under the ignored work directory.

```sh
export CARGO_TARGET_DIR="$PWD/.reference/udp-reply-target"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0
cargo +1.99.1 test --manifest-path tools/transport/udp-reply-trial/Cargo.toml --release --locked --offline
taskset --cpu-list 0,1 python3 tools/transport/evaluate_udp_replies.py .reference/shared-new.json
python3 tools/transport/verify_udp_replies.py .reference/shared-new.json
taskset --cpu-list 0,1 python3 tools/transport/udp_affinity_trial.py --collect .reference/separate-new.json
python3 tools/transport/udp_affinity_trial.py .reference/separate-new.json
python3 tools/transport/check_udp_reply_evidence.py
```

The final command verifies all four submitted records offline. It recomputes
the summary and tests 13 mutations per schedule plus four affinity and
queue controls. The original seven wire observer controls run before each
collection. The full evidence verifier runs the offline check before the
separate integrated-forwarder freshness guard.
