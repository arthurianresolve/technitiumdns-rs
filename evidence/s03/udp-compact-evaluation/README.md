# S03-UDP-BATCH-008 · Grouped replies across ready queues

The [48-queue receiver](../../../tools/transport/udp_compact.rs) returned
all **795,648** expected replies across 48 processes, including 393,216
overload replies. It reduced nominal listener receive capacity by 25%
and used fewer CPU ticks than the [64-queue receiver](../udp-shards-evaluation/README.md)
in both paired comparisons. Keep the ordinary daemon sockets. Schedule B
missed the low-load p99 limit against 64 queues. Neither schedule achieved
the required 5% throughput gain against doubled copy.

## Paired results

[Schedule A](run-0.json) and [schedule B](run-1.json) each ran 24
interleaved triples at `7c56848b`. The [offline replay](../../../tools/transport/verify_udp_shards.py)
checks both historical control binaries and their generated sources,
then recomputes the [summary](summary.json) from every pair. Ratios
divide candidate by control. The original rule requires saturation
throughput of at least 1.05, low-load p99 and CPU ratios at most 1.05
and no added loss in any phase of any pair.

| Schedule | Control | Throughput | Low p99 | CPU ticks | Worst extra loss | Pass |
|---|---|---:|---:|---:|---:|---|
| A | 64 queues | 1.0595 | 0.8921 | 0.9091 | 0 | Yes |
| B | 64 queues | 1.1020 | 1.0691 | 0.9000 | 0 | No |
| A | Doubled copy | 0.9950 | 0.8738 | 1.0000 | 0 | No |
| B | Doubled copy | 0.9929 | 0.9206 | 1.0000 | 0 | No |

Both multi-queue variants had zero listener and client drops. Doubled
copy lost 3,177 and 15,279 queries at the listener during overload.
All received replies matched their client, source endpoint, ID and bytes.
There were no saturation or recovery losses. The nine client addresses
used seven ports each during overload in all three variants. This does
not resolve the earlier nine-port observer limit.

## Where the savings came from

The adapter consumes only descriptors already returned by one epoll
wait. Each receive fills unused slots in the same 16-packet batch.
A truncated datagram consumes its slot. The adapter edits valid synthetic
REFUSED replies in place and groups them by queried address because
each sendmmsg call shares one IPv4 packet-info control. A partial send
advances only by its confirmed prefix. There is no batch-fill delay.

| Median per process | 64 queues A / B | 48 queues A / B |
|---|---:|---:|
| Bytes copied into a separate reply payload | 10,534,048 / 10,534,048 | 0 / 0 |
| Send attempts | 16,576 / 16,576 | 5,434.5 / 5,120 |
| Receive calls | 10,035.5 / 9,680.5 | 14,940 / 14,551 |
| CPU ticks across timed phases | 11 / 11 | 10 / 9 |

The additional receives offset some send savings. Each queue has a
425,984-byte receive limit, for 19.5 MiB combined versus 26 MiB.
These are socket limits. Kernel memory use and process allocations
were not profiled. Random distribution can reorder datagrams.
The smaller group, in-place handling and grouped sends changed together.

Kernel CPU pressure during the samples was 2.41% and 6.71%. The shared
host also ran other workloads. Paired saturation ratios against 64 queues
ranged from 0.916 to 1.436 and 0.437 to 1.614. CPU accounting uses 100 Hz
process ticks. The observations carry no deployment or Q042 target credit.

Two exploratory 12-triple pilots of the grouped approach had throughput
ratios of 0.958 and 1.066 against 64 queues. Two further 12-triple pilots
specialized speculative single reads and one-packet sends. Against the
grouped approach, p99 ratios were 0.899 and 0.964, while throughput ratios
were 1.018 and 0.968. The extra path was dropped. These exploratory runs
are separate from both complete schedules above.

## Reproduction

Use a clean Linux checkout with private network namespaces enabled and
the [same queue settings](../udp-queue-evaluation/README.md#method-and-reproduction-for-both-follow-ups).
The recorded runs used Linux 6.12.122 x86-64, Python 3.13.5 and locked
offline Rust 1.99.1 release builds. The live regression checks idle wake-up,
malformed input, a stalled listener and a stalled observer. With nine ports
the observer must overflow. With 63 ports each candidate must return
all 8,192 replies. The timed runs do not stall either side.

```sh
tools/transport/build_udp_poll_queue.sh
tools/transport/build_udp_shards.sh
tools/transport/build_udp_compact.sh
python3 -B tools/transport/check_udp_shards.py --compact
for repeat in 0 1; do
    taskset --cpu-list 0,1,2 python3 -B tools/transport/udp_compact_trial.py "$repeat"
done
```

Replay the submitted synthetic records without opening sockets.

```sh
python3 -B tools/transport/verify_udp_shards.py
python3 -B -m unittest discover -s tools/transport -p 'test_udp_*.py'
```
