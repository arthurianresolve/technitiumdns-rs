# Does a larger listener queue make UDP batching reliable?

**Keep the default queue.** In `S03-UDP-BATCH-003`, the doubled queue
eliminated saturation drops across both schedules. It did not consistently
improve throughput or prevent overload losses. Default-queue receive
batching with payload reuse had zero drops across all 24 of its processes.
It exceeded 5% throughput twice but missed the low-load latency gate once.
The [next experiment](../udp-adaptive-evaluation/README.md) tests whether
a single receive after idle helps with this limit.

The [original 3.1%](../udp-batch-evaluation/README.md) already combined
batching and reuse. Its sending and draining schedule differed from the
[concurrent driver](../udp-reply-evaluation/CONCURRENT.md) used here.
All ratios below use new controls in the same experiment. The change in
driver timing prevents attribution of the difference to the adapter alone.

## Results on 24 December 2026

Each row compares a candidate with recvmsg plus fresh copies at **the same
queue size**. Ratios are paired medians of 12 comparisons per schedule.
Loss is the largest increase in any phase of any pair. The rule requires
throughput at least 1.05, low-load p99 and CPU each at most 1.05, and
zero extra loss in every pair and phase. A pass here applies to one
adapter comparison only.

| Schedule | Queue | Mode | Throughput | Low p99 | CPU | Extra loss | Pass |
|---|---|---|---:|---:|---:|---:|---|
| A | Default | Reuse | 1.0610 | 1.0790 | 0.9000 | 0 | No |
| A | Default | In-place | 1.0808 | 1.0516 | 0.9000 | 81 | No |
| A | Default | Single | 1.0616 | 1.1751 | 0.9000 | 47 | No |
| A | Default | Grouped | 1.0733 | 1.0240 | 0.9000 | 123 | No |
| A | Double | Reuse | 1.0476 | 1.2217 | 0.9545 | 745 | No |
| A | Double | In-place | 1.0297 | 1.1209 | 0.9000 | 186 | No |
| A | Double | Single | 1.0426 | 1.0579 | 0.9045 | 2,426 | No |
| A | Double | Grouped | 1.0583 | 1.1568 | 0.9000 | 390 | No |
| B | Default | Reuse | 1.0750 | 0.9756 | 0.9000 | 0 | Yes |
| B | Default | In-place | 1.0728 | 1.1028 | 0.9000 | 34 | No |
| B | Default | Single | 1.0690 | 1.0289 | 0.9000 | 56 | No |
| B | Default | Grouped | 1.0704 | 0.9837 | 0.9000 | 0 | Yes |
| B | Double | Reuse | 1.0436 | 0.8791 | 0.9091 | 0 | No |
| B | Double | In-place | 1.0602 | 1.0039 | 0.9000 | 928 | No |
| B | Double | Single | 1.0595 | 1.0026 | 0.9000 | 0 | Yes |
| B | Double | Grouped | 1.0903 | 1.0320 | 0.9000 | 0 | Yes |

The [summary](summary.json) also compares each doubled-queue mode with its
default-queue counterpart and with default copy. For fixed reuse, doubling
alone produced throughput ratios 0.9877 and 0.9853. The default queue lost
191 saturation packets across all five modes in A and zero in B. The larger
queue lost zero in both. All nine client sockets had zero drops in all 240
processes. All observed loss reconciled to listener receive-buffer errors.

## Method and reproduction for both follow-ups

[Schedule A](run-0.json) and [schedule B](run-1.json) used source parent
`9ccb37ea1b7ce616ce6bcdde1a228bb487e8c5cd` with the recorded development
[patch](../../../tools/transport/udp_queue.patch) and
[collector](../../../tools/transport/udp_queue_trial.py). The original
adapter and production sources were untouched. The patch checks effective
SO_RCVBUF with getsockopt. Linux reported 212,992 bytes by default and
425,984 after a 212,992-byte request. Client buffers stayed at 425,984.
Each of six rotated forward/reverse blocks ran at both sizes. Queue order
alternated by half-block and reversed in B. Each comparison matches the
same half-block. The same optimized binary ran every mode in both schedules.

For each process the unchanged observer sent three malformed controls,
32 warm-up frames, 128 sequential queries, 32 bursts of 256, one burst
of 8,192 and 32 recovery queries. Each synthetic DNS-shaped packet had an
independently expected REFUSED echo, ID, source, port and client. The
100 ms window, quiet tail, 16-packet scheduling cap and no-wait behavior
were unchanged. Every process exited zero. No wrong bytes, duplicates,
strays, malformed replies, warm-up, low-load or recovery losses occurred.

Each schedule ran serially in its own loopback-only Linux network namespace.
CPUs 0, 1 and 2 ran the Python sender, Rust adapter and concurrent Python
receiver respectively. Both follow-ups used a shared x86_64 KVM guest
reporting Ryzen 7 5800U, Linux 6.12.121+deb13-cloud-amd64, Python 3.13.5
and Rust 1.99.1. Host CPU pressure during samples was 1.59% in A and 0.66%
in B. Power, clock and unrelated work were uncontrolled. CPU uses 10 ms
ticks. Throughput includes generation, synchronization and timeouts. The
reports retain every sample, native exit, pressure, build and source hashes.
Ranges are descriptive. No allocator, NIC or full daemon claim follows.

Run in a fresh checkout with these CPUs, queue limits and offline packages.
Each command uses a new output file. The build copies only the standalone
trial to ignored storage and applies the named patch. Check the printed
digests against each report before treating builds as identical.

```sh
for trial in queue adaptive; do
    tools/transport/build_udp_followup.sh "$trial"
    for repeat in 0 1; do
        taskset --cpu-list 0,1,2 python3 "tools/transport/udp_${trial}_trial.py" "$repeat"
    done
done
python3 tools/transport/verify_udp_queue.py
python3 tools/transport/verify_udp_adaptive.py
python3 -m unittest discover -s tools/transport -p test_udp_followup.py
```

The offline checkers pin the submitted reports and recompute the decisions.
Each rejects 20 mutations. Four shared decision tests exercise exact limits,
a losing pair despite lower total loss and the separate sensitivity checks.
Live reruns stay under `.reference` and require their own provenance review.
