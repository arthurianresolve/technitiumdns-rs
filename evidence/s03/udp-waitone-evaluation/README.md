# UDP first-packet receipt on a dedicated thread

S03-UDP-BATCH-005 tests whether waiting in the receive syscall can reduce
low-load latency without waiting for a full batch. The [Linux adapter](../../../tools/transport/udp_waitone.rs)
uses a blocking socket with MSG_WAITFORONE. It sleeps for one packet,
drains up to 15 more queued packets and replies with one reusable payload
and a source-specific nonblocking sendmsg. A 100 ms socket timeout allows
idle wake-ups. Stop is an explicit test datagram. The implementation uses
a dedicated thread and bypasses Tokio readiness for both receipt and send.
This trial measures the combined path. It cannot isolate the syscall's effect.

## Results

| Schedule | CPU pressure | Throughput ratio | Low p99 ratio | CPU ratio | Pairs with extra loss | Worst extra loss | Pass |
|---|---:|---:|---:|---:|---:|---:|---|
| [A](run-0.json) | 4.99% | 1.0920 | 0.8390 | 0.9000 | 7 | 123 | No |
| [B](run-1.json) | 2.10% | 1.0834 | 0.8710 | 0.8333 | 10 | 1,859 | No |
| [Repeat A](run-2.json) | 0.85% | 1.1117 | 0.9548 | 0.9000 | 0 | 0 | Yes |
| [Repeat B](run-3.json) | 0.80% | 1.1060 | 1.0699 | 0.8535 | 0 | 0 | No |

Every row compares 24 matched pairs with recvmsg plus fresh copies on
the default 212,992-byte listener queue. Each forward/reverse trio has
one copy process, one fixed Tokio recvmmsg/reuse process and one dedicated
receiver. The [summary](summary.json) includes direct comparisons with
fixed reuse, absolute medians, loss by socket type and the separate
saturation-loss-free diagnostic. A and B had 93 and zero candidate client
drops respectively. All other observed losses in those candidate runs
were listener drops. The [doubled-queue follow-up](../udp-buffered-evaluation/README.md)
removed saturation loss but failed under overload.

The [collector](../../../tools/transport/udp_waitone_trial.py) kept the
[workload and environment](../udp-queue-evaluation/README.md#method-and-reproduction-for-both-follow-ups).
All 24 ratios count. Paired median throughput must reach 1.05, low-load
p99 and CPU must each stay at or below 1.05 and no phase of any pair
may lose extra packets. The 128 sequential queries give a p99 based on
the second slowest response. A timeout can dominate the throughput ratio.
Pressure is the change in Linux CPU PSI some time divided by measured
wall time. Concurrent builds were observed during the first campaign.

## Reproduction

A and B used `ac022d638730e7224806f935f873ec371c9bfc29`. Both repeats
used `36a013bbc309f6db17df8dd4cece7312b5788102` with the identical binary
and measured source hashes. The two repeats were planned together after
the queue experiment. Before starting the pair, sample CPU pressure and
compiler activity every two seconds for at least 15 seconds. The observed
10-second pressure average stayed below 1% with no active compiler or
Cargo process. This start condition cannot guarantee CPU isolation.
No pair or schedule was replaced.

Use a clean checkout of the second revision for both builds, with the
offline dependencies and Linux settings in the linked workload. Keep
each run under a separate directory before repeating. The collector
opens output exclusively. The original filenames 0 and 1 map to 2 and
3 in the submitted repeat reports. Run the two final checks from the
evidence revision with both adapters still in place.

```sh
tools/transport/build_udp_followup.sh waitone
tools/transport/build_udp_buffered.sh
for kind in waitone buffered; do
    for repeat in 0 1; do
        taskset --cpu-list 0,1,2 python3 "tools/transport/udp_${kind}_trial.py" "$repeat"
    done
done
python3 tools/transport/check_udp_waitone.py
python3 tools/transport/verify_udp_waitone.py
```

The daemon is unchanged. Before adoption, repeat on a dedicated host
with real handlers and controlled offered traffic. Account for overload
drops, ownership and cancellation, deadlines, per-client fairness, memory,
send backpressure, fallback and IPv6 interface scope. Q042 remains open.
