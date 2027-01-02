# Combining bounded polling and listener headroom

**The p99 miss cleared in both schedules against both controls.** All
limits passed twice against the original default-queue copy baseline.
One overload pair failed against copy at the same larger queue size.
Keep the daemon unchanged pending dedicated-host and daemon testing.

S03-UDP-BATCH-008 combines [polling after singleton receives](../udp-poll-evaluation/README.md)
with a 425,984-byte receive queue. The earlier [queue experiment](../udp-buffered-evaluation/README.md)
avoided saturation drops with this capacity. Each [matched trio](../../../tools/transport/udp_poll_queue_trial.py)
includes recvmsg with fresh copies at the default 212,992-byte queue,
the same copy path at 425,984 bytes and the polling candidate at 425,984
bytes. Linux doubles the requested buffer. All three check the effective
size. The nine client queues stay fixed.

[Schedule A](run-0.json) and [schedule B](run-1.json) used one release
binary at `fa19afac65d431fa21ce1a0a0e348551d5b9925f`. Each includes twelve
rotated forward/reverse blocks. All 24 pairs per control count. Paired
median throughput must reach 1.05, low-load p99 and CPU must each be
at most 1.05, and no pair may have extra loss in any phase.

## Results

| Schedule | Copy control | Throughput ratio | Low p99 ratio | CPU ratio | Pairs with extra loss | Worst extra loss | Pass |
|---|---|---:|---:|---:|---:|---:|---|
| A | Default | 1.1118 | 0.8063 | 0.9000 | 0 | 0 | Yes |
| A | Doubled | 1.0895 | 0.7663 | 0.9000 | 0 | 0 | Yes |
| B | Default | 1.0977 | 0.7662 | 0.9000 | 0 | 0 | Yes |
| B | Doubled | 1.0747 | 0.8017 | 0.9000 | 1 | 366 | No |

CPU pressure during samples was 0.65% and 0.94%. The [summary](summary.json)
includes all three variants, separate socket drops, poll counts and
the saturation-loss-free sensitivity check. All decisions use all pairs.

The polling adapter lost no saturation packets and no client replies
at the receiving sockets. Overload losses were confined to the listener.
In A, process 71 lost seven packets against 223 for default copy and
47 for doubled copy. In B, process 51 lost 366 against 547 for default
copy and zero for doubled copy. No other candidate process lost packets.
The single increase in B fails the same-queue comparison even though the
default comparison passed. All replies received had the expected source,
client, port, payload and ID. Recovery had no loss.

The default comparison measures the combined effect of queue size,
dedicated receipt, payload reuse and bounded polling. The doubled copy
comparison holds queue size constant. The [poll-only comparison](../udp-poll-evaluation/README.md)
separates polling from blocking receipt. These measurements do not
establish a production gain or a universal loss bound.

## Reproduction

Use the [same Linux host settings and workload](../udp-queue-evaluation/README.md#method-and-reproduction-for-both-follow-ups)
in a clean checkout. Before starting the schedules, sample CPU PSI avg10
and active processes every two seconds for at least 15 seconds. The
observed pressure stayed below 1% with no active Cargo, compiler or tdnsd
process at those checks. This is a shared host with uncontrolled clock,
power and concurrent activity.

```sh
tools/transport/build_udp_poll_queue.sh
for repeat in 0 1; do
    taskset --cpu-list 0,1,2 python3 tools/transport/udp_poll_queue_trial.py "$repeat"
done
```

The [offline checker](../../../tools/transport/verify_udp_waitone.py) pins
all submitted captures, recomputes the original thresholds and checks
the poll counters against receive bounds. To exercise the live
[idle and burst regression](../../../tools/transport/check_udp_waitone.py),
build all four adapters from a clean evidence checkout.

```sh
tools/transport/build_udp_followup.sh waitone
tools/transport/build_udp_buffered.sh
tools/transport/build_udp_poll.sh
tools/transport/build_udp_poll_queue.sh
python3 tools/transport/check_udp_waitone.py
python3 tools/transport/verify_udp_waitone.py
python3 -m unittest discover -s tools/transport -p 'test_udp_*.py'
```

These synthetic IPv4 loopback measurements grant no daemon, structural
coverage or independent review credit. Q042 remains open.

The [four-singleton follow-up](../udp-poll-tuned-192-four-evaluation/README.md)
also cleared the paired p99 and throughput limits, but failed the zero-extra-
loss gate against both copy controls in both schedules. It does not supersede
the deferral above.
