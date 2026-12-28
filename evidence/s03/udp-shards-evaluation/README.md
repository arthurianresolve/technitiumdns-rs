# S03-UDP-BATCH-008 follow-up · Listener and observer overflow

**Keep the ordinary daemon sockets.** The [original comparison](../udp-poll-queue-evaluation/README.md)
lost 366 extra queries in one same-queue pair. The experimental Linux
[receiver](../../../tools/transport/udp_shards.rs) recorded zero listener
drops in all 96 candidate processes below. The nine-port observer dropped
9,839 replies in one schedule. The larger observer received every candidate
reply. Neither configuration passed the full performance rule.

## What changed

One receiver on CPU 1 services 64 IPv4 SO_REUSEPORT sockets using
level-triggered epoll. A classic socket filter selects a random queue per
datagram, independent of the DNS contents. This can reorder requests from
a single flow. Each ready socket gets at most 16 messages per turn. The
adapter keeps the original response bytes, source-address selection,
bounded polling budget and idle timeout. Unsupported setup fails explicitly.
There are no retries, host setting changes or new daemon dependencies.

Each listener has a checked 425,984-byte receive limit. The group has
**26 MiB of nominal receive capacity**, 64 times the single-socket control,
plus descriptor and kernel overhead. These limits do not measure committed
memory. The first observer uses nine client addresses with one port each
(3.65625 MiB). The second uses seven ports per address during overload
(25.59375 MiB) for **every** variant. The latter changes flow identity and
receiver cost. Compare within each schedule. No result isolates the effect
of queue selection at equal total memory.

## Measurements

Each schedule has 24 matched triples, one fresh process per variant.
The two controls use the original doubled-queue binary. The candidate
replaces default copy in the original order. The sender and observer
use CPUs 0 and 2. Saturation is 32 bursts of 256. Overload is a single
unpaced burst of 8,192. All losses occurred in overload. Counts below
separate listener and client drops. CPU pressure is the change in the
host's CPU PSI some counter divided by elapsed sample time.

| Ports and schedule | CPU pressure | Copy listener / client | Poll listener / client | Candidate listener / client |
|---|---:|---:|---:|---:|
| [9 A](run-0.json) | 1.75% | 3,881 / 0 | 203 / 0 | 0 / 0 |
| [9 B](run-1.json) | 17.51% | 50,329 / 530 | 41,613 / 740 | 0 / 9,839 |
| [63 A](run-2.json) | 15.33% | 41,566 / 0 | 32,310 / 0 | 0 / 0 |
| [63 B](run-3.json) | 0.81% | 1,714 / 0 | 0 / 0 | 0 / 0 |

All 393,216 candidate overload replies with the expanded observer matched
their ID, client, source endpoint and expected bytes. The two schedules
used different host loads. The [summary](summary.json) retains every
pair, including all client drops. Ratios divide candidate by control.
Throughput uses saturation, latency uses low-load p99 and CPU uses
process ticks over the timed phases.

| Ports and schedule | Control | Throughput | Low p99 | CPU | Worst extra loss |
|---|---|---:|---:|---:|---:|
| 9 A | Copy | 0.9587 | 0.7053 | 1.0000 | 0 |
| 9 A | Poll | 0.8544 | 0.9665 | 1.1339 | 0 |
| 9 B | Copy | 1.0121 | 0.9049 | 1.1818 | 209 |
| 9 B | Poll | 0.8914 | 1.1941 | 1.3000 | 247 |
| 63 A | Copy | 0.9137 | 0.8190 | 1.1181 | 0 |
| 63 A | Poll | 0.8744 | 1.2662 | 1.2857 | 0 |
| 63 B | Copy | 0.9277 | 0.7967 | 1.1250 | 0 |
| 63 B | Poll | 0.8323 | 0.9611 | 1.1875 | 0 |

All eight comparisons missed the 1.05 throughput minimum. The original
p99 and CPU ceilings are 1.05, with no added loss in any pair or phase.
Linux reported receive-buffer errors equal to the sum of socket drops.
The harness checks listener inodes across phases, reconciles sent replies
with losses on both sides, and rejects missing or invalid observations.

## Reproduction and rejected approaches

The original workload reproduced variable listener loss on this shared
host. A bounded read-ahead pilot added up to 2,670 drops in a pair.
An eight-socket pilot added 404 against polling. After correcting sparse
readiness handling, the eight-socket flow-hash experiment at `fd490f44`
still lost 5,357 and 397 listener datagrams across its two schedules.
Busy flows accumulated on a subset of queues. These are exploratory
observations outside the four pinned schedules.

The [stall regression](../../../tools/transport/check_udp_shards.py)
stops the adapter until all 8,192 queries have been submitted, then waits
for the adapter to send all replies before draining the observer. Across
three repetitions the single listener lost 7,925 each time. With the new
listener, nine ports lost 5,791, 5,790 and 5,798 replies at the observer.
With 63 ports neither side lost packets. The test checks attribution and
identity without depending on an exact kernel queue capacity. It also
checks idle wake-up, malformed input, truncation and shutdown.

Run from a clean Linux checkout with private network namespaces enabled,
the original [queue settings](../udp-queue-evaluation/README.md#method-and-reproduction-for-both-follow-ups)
and Rust 1.99.1 dependencies available offline. The captures use
`9be7a870` for nine ports and `9134b28b` for 63. Candidate and control
artifacts were identical across schedules for their respective roles.
The final stall regression is separate from the timed captures.

```sh
tools/transport/build_udp_poll_queue.sh
tools/transport/build_udp_shards.sh
python3 -B tools/transport/check_udp_shards.py
work=.reference/udp-shards
for driver in udp_shards_trial udp_shards_observer; do
    mkdir "$work/$driver"
    for repeat in 0 1; do
        taskset --cpu-list 0,1,2 python3 -B "tools/transport/$driver.py" "$repeat"
        mv "$work/run-$repeat.json" "$work/$driver/"
    done
done
```

Replay the submitted synthetic records without opening sockets.

```sh
python3 -B tools/transport/verify_udp_waitone.py
python3 -B tools/transport/verify_udp_shards.py
python3 -B -m unittest discover -s tools/transport -p 'test_udp_*.py'
```

The measured host used Linux 6.12.122 on x86-64 and Python 3.13.5.
Other work, including compiler processes, ran on this host. Frequency,
power and scheduling were uncontrolled. No NIC, independent external
observer, full daemon, admission fairness or target service budget was
tested. Keep Q042 open. A deployment comparison must account for shared
admission, queue memory, flow ordering, client capacity and recovery.
