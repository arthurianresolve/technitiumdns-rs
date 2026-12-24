# Bounded polling after consecutive singleton receives

**Low-load p99 passed in both schedules.** S03-UDP-BATCH-007 reduced
paired p99 against both copy and blocking receipt. It met throughput
and CPU limits against copy. Additional listener loss in six matched
pairs prevents adoption. The [queue follow-up](../udp-poll-queue-evaluation/README.md)
checks whether more listener headroom resolves the loss.

## Mechanism

After two consecutive single-packet receives, the [dedicated adapter](../../../tools/transport/udp_poll.patch)
may try nonblocking recvmmsg for up to 96 µs. A hit returns immediately.
Expiry resets the streak and restores blocking MSG_WAITFORONE. The
[budget](../../../tools/transport/udp_poll.rs) starts with 6 ms of credit,
refills at 5% of elapsed time and charges a full window even for an early
hit. This limits reserved polling time. It does not bound scheduler delays
or the time to finish a syscall already in progress. Multiple queued
packets reset the streak. No packet waits for a batch to fill.

## Measurements

[Schedule A](run-0.json) and [schedule B](run-1.json) used one release
binary built at `e23a87089c59a338486cd44884c47b8cf833bb44`. Both ran
the unchanged [concurrent workload and limits](../udp-waitone-evaluation/README.md)
with the default 212,992-byte listener queue. Each schedule retained all
24 rotated matched trios. The two controls were recvmsg with fresh copies
and the dedicated receiver with polling disabled.

| Schedule | Control | Throughput ratio | Low p99 ratio | CPU ratio | Pairs with extra loss | Worst extra loss |
|---|---|---:|---:|---:|---:|---:|
| A | Copy | 1.0913 | 0.8408 | 0.9000 | 4 | 1,861 |
| A | Blocking | 1.0012 | 0.8428 | 1.0000 | 4 | 1,743 |
| B | Copy | 1.0811 | 0.9856 | 0.9091 | 2 | 1,996 |
| B | Blocking | 0.9554 | 0.8912 | 1.0000 | 5 | 2,090 |

A and B measured 0.99% and 1.43% CPU pressure. The candidate had 3,798
successful polls from 27,963 attempts in A and 4,290 from 29,471 in B.
The [summary](summary.json) retains all comparisons. The candidate's
saturation and overload listener drops were 659 and 3,065 in A and 5
and 5,215 in B. No candidate client dropped a response. Against copy,
the saturation-loss-free subsets gained 9.35% and 5.32%. They have no
effect on acceptance. Blocking and polling used similar CPU at the
available 10 ms resolution. A throughput benefit from polling alone
has not been established.

## Reproduction

Use a clean Linux checkout with Rust 1.99.1, offline locked dependencies
and the [same host settings](../udp-queue-evaluation/README.md#method-and-reproduction-for-both-follow-ups).
The [collector](../../../tools/transport/udp_poll_trial.py) requires a fresh
output directory for each build. Start both schedules serially after
at least 15 seconds of CPU PSI avg10 under 1% and no active compiler
or Cargo process, sampled every two seconds. Other activity remains
uncontrolled. Use the evidence revision for verification.

```sh
tools/transport/build_udp_poll.sh
for repeat in 0 1; do
    taskset --cpu-list 0,1,2 python3 tools/transport/udp_poll_trial.py "$repeat"
done
python3 tools/transport/verify_udp_waitone.py
python3 -m unittest discover -s tools/transport -p 'test_udp_*.py'
```

The daemon is unchanged. The measurements cover synthetic IPv4 loopback
replies. Dedicated-host daemon, deadline, fairness, idle CPU, cancellation,
IPv6 and interface-specific checks remain open under Q042.
