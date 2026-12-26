# Does doubling the queue protect first-packet receipt?

**Keep the default queue.** For S03-UDP-BATCH-006, both modes with a
425,984-byte listener queue avoided saturation drops across 48 processes
each. Overload still lost packets. The second schedule missed throughput
against copy with the same queue and p99 against copy with the default
queue. No comparison passed all limits.

The [collector](../../../tools/transport/udp_buffered_trial.py) substituted
a second copy control for fixed reuse in the [default-queue experiment](../udp-waitone-evaluation/README.md).
The [patch](../../../tools/transport/udp_buffered.patch) checks the effective
listener queue after requesting 212,992 bytes. Client buffers, workload,
pairing and decision rules stayed unchanged. Both [A](run-0.json) and
[B](run-1.json) used one binary from `36a013bbc309f6db17df8dd4cece7312b5788102`.

| Schedule | Copy control | Throughput ratio | Low p99 ratio | CPU ratio | Pairs with extra loss | Worst extra loss |
|---|---|---:|---:|---:|---:|---:|
| A | Default | 1.1524 | 0.7401 | 0.8462 | 9 | 1,468 |
| A | Doubled | 1.1105 | 0.8273 | 0.8397 | 8 | 1,315 |
| B | Default | 3.7257 | 1.1378 | 0.9167 | 8 | 3,083 |
| B | Doubled | 1.0191 | 0.8003 | 0.8516 | 8 | 1,648 |

CPU pressure during samples was 3.65% and 6.32%. Concurrent builds were
observed. In B, 17 of 24 default-copy processes lost saturation packets.
Timeouts inflate the throughput comparison. The seven pairs with zero
saturation loss had a median ratio of 1.0652. The same-queue comparison
had 24 such pairs. All decisions use all pairs. The [summary](summary.json)
also reports the queue-only comparison and absolute medians. A median of
paired ratios can differ substantially from a ratio of medians.

The dedicated receiver lost 8,775 and 25,188 packets at the listener in
overload. Client drops added 1,333 in A and zero in B. Warm-up, low-load
and recovery completed without loss. The isolated regression checks idle
wake-up, truncation, malformed frames, exact reply identity across two
destinations, the payload boundary and stop handling for both queues.
See [reproduction](../udp-waitone-evaluation/README.md#reproduction).
