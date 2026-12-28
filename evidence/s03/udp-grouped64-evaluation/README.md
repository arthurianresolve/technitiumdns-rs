# S03-UDP-BATCH-008 · Grouped replies at the original 26 MiB limit

**Prefer grouped 64 for further receiver tests.** At the original 64-queue
capacity, grouping improved paired median saturation throughput by 7.63%
and 7.34% and reduced timed process CPU ticks by 9.55% and 10.00%.
The 48-queue configuration lost packets in every stalled, fully padded
burst. Both 64-queue configurations delivered all replies in that test.
The comparison supports keeping the extra burst capacity for this workload.

This is a synthetic REFUSED adapter on shared Linux loopback. Keep the
daemon default and Q042 target decision open. A release decision still
needs the full daemon, an independent generator and observer, agreed
limits, physical network measurements and independent review.

## Timed comparisons

All **2,386,944** timed-schedule queries across the three variants matched
their expected replies, including 795,648 for grouped 64. There were no
listener or client drops in any phase. The [summary](summary.json) uses
all matched pairs, including the slowest. Each ratio is the median of
candidate-to-control ratios within pairs. CPU uses 100 Hz process ticks
over the timed phases. Latency uses the low-load p99.

| Schedule | Control for grouped 64 | Saturation throughput | Low p99 | CPU ticks | Worst extra loss | Pass |
|---|---|---:|---:|---:|---:|---|
| [A](run-0.json) | Individual 64 | 1.0763 | 0.8586 | 0.9045 | 0 | Yes |
| [B](run-1.json) | Individual 64 | 1.0734 | 1.0133 | 0.9000 | 0 | Yes |
| A | Grouped 48 | 1.0024 | 1.0751 | 1.0000 | 0 | No |
| B | Grouped 48 | 0.9798 | 0.8686 | 1.0000 | 0 | No |

The existing gate requires throughput of at least 1.05, p99 and CPU
ratios of at most 1.05, and no additional loss in any pair or phase.
Against grouped 48, neither schedule had a 5% throughput gain, and
schedule A exceeded the p99 ceiling. The stronger case for keeping
64 queues comes from the stalled bursts below.

Median send attempts per process fell from 16,576 for individual sends
to 4,659.5 and 4,864 for grouped 64. Host CPU pressure during the samples
was 4.52% and 9.02%. The individual paired throughput ratios against the
equal-capacity control ranged from 0.547 to 1.986 in A and from 0.495
to 2.134 in B. Load, frequency and scheduling were uncontrolled. The
results do not establish an improvement on every pair or a production gain.

## Stalled bursts

For each variant and message mix, 12 bursts offered 98,304 queries.
All observer sockets reported zero drops. Only the 48-queue listener
lost packets, all with the larger messages. Its loss rate was 0.526%.

| Receiver | Mixed listener drops A / B | Padded listener drops A / B | Padded bursts with loss |
|---|---:|---:|---:|
| Individual 64 | 0 / 0 | 0 / 0 | 0 of 12 |
| Grouped 48 | 0 / 0 | 280 / 237 | 12 of 12 |
| Grouped 64 | 0 / 0 | 0 / 0 | 0 of 12 |

## What the controls isolate

All three Linux IPv4 loopback adapters route each datagram independently
to a randomly selected SO_REUSEPORT socket. The effective receive limit
is 425,984 bytes per socket. The group limits are 26 MiB for 64 sockets
and 19.5 MiB for 48. These are nominal limits, not measurements of memory
consumption. No daemon setting or host limit changed.

* Compare grouped 64 with [individual sends on 64 queues](../udp-shards-evaluation/README.md)
  to measure the combined effect of editing replies in place, reading across
  ready sockets and grouping sends by source address at equal receive capacity.
* Compare grouped 64 with [grouped 48](../udp-compact-evaluation/README.md)
  to assess the queue-count trade-off. The collector checks that only
  the queue-count constant differs in the generated trees. This changes
  total capacity, flow distribution and the size of the epoll set together.

The [collector](../../../tools/transport/udp_grouped64_trial.py) ran the
two original schedules at `c0a17c2f`, substituting grouped 64 for the
single-socket copy control. Each schedule includes 24 matched triples
with a fresh process for every observation. The sender, receiver and
observer use CPUs 0, 1 and 2. Nine client addresses use a single port
each except during overload, when each uses seven. The workload keeps
the original 32 warm queries, 128 low-load queries, 32 saturation bursts
of 256, one unpaced overload burst of 8,192 and 32 recovery queries.

Each schedule also has six separate triples per stalled workload.
The [stall check](../../../tools/transport/check_udp_shards.py) pauses
the receiver until 8,192 datagrams have been submitted, then waits for
the receiver to finish sending before draining all 63 observer sockets.
The mixed workload alternates short and EDNS-padded messages. The padded
workload keeps the IDs, endpoint selection and client order while making
every request and reply 1,232 bytes. The live check reconciles socket
and namespace drops, confirms the number sent and correlates reply
source, client, ID and bytes. A paused process is a deliberate stress
condition. Its losses are reported separately from the timed comparisons.

## Reproduction

Use a clean checkout, private network namespaces and the
[original Linux queue settings](../udp-queue-evaluation/README.md#method-and-reproduction-for-both-follow-ups).
The builds require the locked dependencies in the local Cargo cache.
The copy binary is an input to the original build checks. It does not
participate in these timed comparisons.

```sh
tools/transport/build_udp_poll_queue.sh
tools/transport/build_udp_shards.sh
tools/transport/build_udp_compact.sh
tools/transport/build_udp_grouped64.sh
for repeat in 0 1; do
    taskset --cpu-list 0,1,2 python3 -B tools/transport/udp_grouped64_trial.py "$repeat"
done
```

Replay the submitted synthetic records without opening sockets.

```sh
python3 -B tools/transport/verify_udp_shards.py
python3 -B -m unittest discover -s tools/transport -p 'test_udp_*.py'
```
