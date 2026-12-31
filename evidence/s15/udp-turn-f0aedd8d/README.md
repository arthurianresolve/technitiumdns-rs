# S15-IO-001 · Bounding work on a ready UDP listener

**[Reusing one request allocation](#reusing-one-request-allocation)
kept mixed low-load p99 under the 5% regression limit in both series.**
The paired changes against stock were **+4.23% / −29.51%**. Series A
missed the post-idle p99 and CPU limits and lost 66 extra overload
replies in one pair. Keep ordinary UDP in production.

The initial eight-attempt limit alone gave +5.61% / −11.32% mixed
low-load p99 and +11.04% / +16.75% after idle. The follow-up tests
allocation reuse with the same limit and fresh controls. The data
do not establish a repeatable latency advantage from either change.

## Paired results

The tables show the median of twelve paired changes in A / B. CPU is
daemon CPU per verified reply. Lower CPU and latency are better. The
last column counts pairs with any extra loss. The first table uses
stock within each block. The second isolates the effect of each change.
Percentages use block ratios, so dividing two reported medians gives
a different statistic.

| Profile and build | Saturation replies/s | Saturation CPU | Low CPU | Low p99 | Overload replies | Post-idle CPU | Post-idle p99 | Extra-loss pairs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Mixed, first | +73.42% / +67.91% | −43.00% / −42.28% | −10.57% / −6.44% | −2.75% / −9.23% | +73.44% / +84.16% | +9.64% / −7.45% | +42.31% / −5.02% | 0 / 0 |
| Mixed, bounded | +62.67% / +57.22% | −39.10% / −38.04% | −1.74% / −4.33% | +5.61% / −11.32% | +67.80% / +70.01% | +3.18% / +3.82% | +11.04% / +16.75% | 0 / 0 |
| Mixed, bounded-pool | +47.85% / +51.10% | −34.29% / −35.34% | −0.12% / +5.82% | +10.55% / −6.75% | +66.23% / +69.30% | −1.47% / +3.43% | +1.48% / +10.76% | 0 / 0 |
| Short, first | +101.14% / +87.57% | −47.94% / −48.75% | −12.22% / +1.73% | −6.33% / +5.92% | +89.46% / +98.58% | −5.07% / −5.46% | −0.06% / −0.57% | 0 / 0 |
| Short, bounded | +81.52% / +84.04% | −47.56% / −47.59% | −8.21% / +4.47% | −9.20% / +2.99% | +79.99% / +84.83% | −5.60% / −4.54% | −7.71% / −6.03% | 0 / 0 |
| Short, bounded-pool | +96.15% / +72.97% | −46.33% / −44.97% | −13.32% / −1.96% | −12.31% / −4.41% | +80.86% / +83.94% | −0.54% / −4.78% | +6.09% / −5.03% | 0 / 0 |
| Padded, first | +56.05% / +64.49% | −36.21% / −37.90% | −8.47% / −6.41% | −4.02% / −12.33% | +67.56% / +62.76% | −6.72% / −7.38% | −8.40% / −7.73% | 0 / 0 |
| Padded, bounded | +41.53% / +50.94% | −31.03% / −33.39% | −1.37% / −2.72% | +2.34% / −10.59% | +59.83% / +57.57% | +5.86% / −1.85% | +16.53% / −3.70% | 0 / 0 |
| Padded, bounded-pool | +44.15% / +51.55% | −32.13% / −33.06% | −2.96% / −6.22% | −5.03% / −6.99% | +53.50% / +54.25% | −1.67% / −3.07% | +0.69% / −0.96% | 0 / 0 |

| Profile and build | Saturation replies/s | Saturation CPU | Low CPU | Low p99 | Overload replies | Post-idle CPU | Post-idle p99 | Extra-loss pairs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Mixed, bounded vs first | −3.53% / −7.58% | +4.98% / +8.47% | +6.81% / +1.13% | −17.54% / +9.40% | −4.00% / −7.48% | −5.96% / +12.68% | −32.97% / +23.16% | 9 / 11 |
| Mixed, bounded-pool vs bounded | −4.06% / −6.09% | +5.20% / +3.47% | +1.01% / +6.38% | −3.46% / +22.75% | −1.59% / −2.09% | −1.66% / +0.16% | −0.66% / +7.26% | 7 / 7 |
| Short, bounded vs first | −2.21% / +1.08% | +2.41% / +1.48% | +0.94% / +2.38% | +7.33% / −14.43% | −8.08% / −4.49% | +0.57% / +4.72% | −8.89% / +3.92% | 7 / 8 |
| Short, bounded-pool vs bounded | +0.79% / −4.69% | −0.34% / +3.93% | −4.54% / +4.36% | +4.28% / −0.59% | +0.86% / −1.45% | +5.59% / +1.18% | +17.72% / −1.21% | 4 / 9 |
| Padded, bounded vs first | −7.14% / −5.74% | +6.10% / +5.35% | +9.40% / +0.48% | +1.85% / −9.77% | −5.02% / −3.46% | +10.07% / +0.73% | +16.48% / +8.04% | 10 / 9 |
| Padded, bounded-pool vs bounded | +1.67% / +2.07% | −2.20% / −0.27% | −6.97% / −0.43% | −4.06% / +10.16% | −0.83% / −1.18% | −6.25% / +2.01% | −9.71% / +7.24% | 7 / 7 |

Only the bounded build with ordinary copies passed both low-load
windows and the full stock comparison on short traffic twice. For padded
traffic, first poll alone and bounded dispatch with a pool passed twice.
No build in this initial trial passed both windows on mixed traffic
in both series.

Compared directly with first poll, the yield reduced mixed saturation
throughput by 3.53% / 7.58% and lost more overload replies in 20 of 24
pairs. Adding the payload pool to bounded dispatch lost more replies
in another 14 of 24 mixed comparisons against bounded dispatch alone.
Neither change delivered a consistent latency advantage.

The bounded build delivered a median 1,876 / 1,902 of 8,192 mixed
overload requests, versus 1,131.5 / 1,127.5 for stock. Its median
saturation minor fault count was zero in both mixed series, versus
87,808 for stock. Median anonymous memory after idle was 1,832 KiB
versus 1,900 KiB. These are whole-process observations.

| Records | Processes | Queries | Verified replies | Listener drops |
|---|---:|---:|---:|---:|
| [A](run-0.json) · [comparisons](summary-0.json) | 144 | 4,248,576 | 3,328,175 | 920,401 |
| [B](run-1.json) · [comparisons](summary-1.json) | 144 | 4,248,576 | 3,327,883 | 920,693 |

All measured losses occurred at the listener during overload. Observer
drops, timed admission denials, major faults and non-overload rounds of
at least 100 ms were zero. Before each series, all four builds passed
the nine ingress scenarios with 1,199 of 1,201 replies and the two
expected denials. Each also served 1,024 warm queries from one client
while a second client's 16 cold requests were held and released in turn.
Each cold answer and all warm answers matched. No extra upstream work
was observed.

Mixed low-load p99 ratios for bounded versus stock ranged from 0.106
to 1.600 in A and 0.055 to 17.642 in B. The median Linux CPU pressure
reading (`some avg10`) before a process was 6.91% / 4.64%. All blocks
are included. The [summaries](summary-0.json) retain the minimum, third,
median, tenth and maximum ratios. These describe variation on a shared
host with uncontrolled clock frequency. The driver and observer shared
CPU 2, the daemon used CPU 3, and all traffic stayed on isolated
loopback on Linux x86-64, AMD Ryzen 7 5800U.

## What the limit controls

The [earlier first-poll trial](../udp-burst-a5468c69/LATENCY.md) reduced
mixed low-load p99 twice. It missed the CPU limit on short requests and
the p99 and loss limits on padded requests. Individual runs experienced
different levels of CPU contention. This experiment asks whether returning
to the executor between groups of ready requests helps and whether
reusing storage adds a benefit after that change.

The [private builder](../../../tools/perf/q042/turn_build.py) applies
these steps to a clean archive of
`f0aedd8d24b2ad3f6f91c3e87023130d2d064539`. Each executable serves a
single ordinary UDP socket with a 212,992-byte receive queue, 16 slots
per peer and 128 total. All use default glibc settings and ordinary sends.

| Build | Behavior |
|---|---|
| Stock | Original task dispatch |
| First | [One poll on the listener](../../../tools/perf/q042/first_poll.rs) after admission when the task set is empty |
| Bounded | First poll with a [per-listener count](../../../tools/perf/q042/turn.rs) and a cooperative yield after eight attempts |
| Bounded with pool | Bounded plus the [4,097-byte copy pool](../../../tools/perf/q042/reuse.rs) from the previous trial |

Eight is half the default per-peer allowance. It is an experimental
choice. The count resets when a receive returns `Pending`. A waiting
request keeps the same pinned future, permit and absolute deadline when
it moves to the usual task set. New requests use ordinary task dispatch
while work is pending. The yield follows the eighth attempt, including a
completed send, so the listener never waits for a group to fill. The
count bounds inline attempts. A single slow synchronous poll can still
delay the listener, and yielding cannot guarantee when another task runs.

## Correctness under contention

The [eight release-library checks](../../../tools/perf/q042/turn_build.py)
ran in individual processes inside an isolated loopback namespace.
The first seven used the bounded transport. The last used a separate
write-stall fixture. These are functional checks with no measured MC/DC
or target-host credit.

| Check | Observation |
|---|---|
| [Held admission and recovery](../../../crates/tdns-transport/tests/admission.rs) | Per-peer and global limits held at 16 and 128, including one below and one above each limit. |
| Ready bursts at capacity | Immediate replies reused both kinds of slots. |
| [Handler panic](../../../crates/tdns-transport/tests/ingress_recovery.rs) | A later request from the same peer succeeded. |
| Count and reset | Attempts one through seven completed. The eighth yielded once. A pending receive reset the count. |
| Ready socket | With 20 queued datagrams, successive polls of the listener completed 8, 8 and 4 sends. All 20 replies arrived intact. |
| One held handler | A second request from that peer hit the one-slot test limit. A different peer received 32 replies before release. Both release and reuse succeeded. |
| Timeout and shutdown | The first held request timed out, its slot became usable and shutdown dropped the next held request without a late reply. |
| Stalled write | A test-only send for ID `0xbeef` stayed pending below the real write deadline. A second peer received a reply before expiry. The test recorded one write timeout and confirmed reuse of the first peer's slot. |

The initial daemon control incorrectly expected the DNSSEC OK bit on
the plain `--upstream-udp` route. Stock rejected that expectation
before timing. The corrected control checks the non-DO request with
the [direct forwarder fixture](../../../tools/reference/replay_resolver_service.py)
and keeps the separate validating resolver checks intact. The pilot
and an allocation observer preflight contribute no measured pairs.

## Comparison rules

The [driver](../../../tools/perf/q042/turn_trial.py) rotates mixed,
49-byte and 1,232-byte authoritative workloads **within each block**.
Each of two series has 12 blocks of four builds per profile. Adjacent
blocks reverse build order. Each build occupies each position three
times per profile. The second series changes the starting order. Retain
all pairs, compare within a profile and series, and keep the original
[traffic and timing windows](../udp-burst-a5468c69/LATENCY.md#measurement-and-controls).

* Each daemon receives 256 warm-up queries, 512 sequential ones, 256
  bursts of 64, one unpaced burst of 8,192 and 64 recovery requests.
  After at least 500 ms idle it receives 4,096 more sequential queries.
* Require at least 5% more correct saturation replies per second and no
  more than 5% higher low-load CPU per reply or p99. Apply the limits to
  unrounded medians of 12 candidate-to-control ratios. Any extra loss in
  a paired phase fails. Any observer loss invalidates the run.
* Apply the same two 5% limits separately after idle. A pass in one
  window cannot compensate for a miss in the other. Compare bounded
  against first to isolate the yield, and bounded with pool against
  bounded to isolate storage reuse.
* Compare exact independently generated answers, client, transaction
  ID and socket losses with the daemon's counters. The overload burst
  measures replies delivered before the observation window closes.
  Sustained overload goodput requires a separate target-host run.

## Allocation check

The [profiler](../../../tools/perf/q042/turn_alloc.py) loaded glibc
2.41's `libmemusage.so` into the measured daemon separately from all
timing runs. Across [24 processes](allocations.json), each build first
answered four mixed bursts of 64. One process then stopped, one served
512 sequential queries, and one served eight more bursts of 64. The
repeat reversed the entire sequence. All 14,336 replies matched with
zero socket drops.

Subtract the primed process totals from each corresponding workload
and divide by 512. The table shows estimates per additional reply.
Both series agreed to the precision shown. Counts cover observed
`malloc`, `calloc` and `realloc` calls and include process cleanup.
Requested bytes measure cumulative allocation volume.

| Build | Sequential calls | Sequential bytes | Burst calls | Burst bytes |
|---|---:|---:|---:|---:|
| Stock | 20.50 | 30,291 | 20.50 | 30,290 |
| First | 19.50 | 30,234 | 19.50 | 30,234 |
| Bounded | 19.50 | 30,234 | 19.50 | 30,234 |
| Bounded with pool | 18.50 | 29,593.5 | 18.50 | 29,593.5 |

The yield left the allocation estimate unchanged. The pool saved
another call and 640.5 requested bytes per reply, equal to the mean
of the two request lengths. Neither measurement establishes live heap
size or a latency improvement.

## Reusing one request allocation

The [next build](../../../tools/perf/q042/slot_build.py) keeps the
eight-attempt limit and the ordinary payload copy. The
[listener](../../../tools/perf/q042/slot.rs) keeps one empty pinned
allocation for the next eligible request. On completion it drops the
entire request in place, including the admission permit. On a pending
poll the task takes the pinned allocation with it. A panic discards
the allocation. The listener never lends storage from a live request.

The [mixed-only trial](../../../tools/perf/q042/slot_trial.py) replaces
the payload pool with this slot in the same balanced order. Each series
uses fresh runs of stock, first, bounded and slot. The three control
executables match the original build hashes. The slot passed all eight
release-library checks above, including the separate stalled-send test.

| Mixed comparison | Saturation replies/s | Saturation CPU | Low CPU | Low p99 | Overload replies | Post-idle CPU | Post-idle p99 | Extra-loss pairs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| First vs stock | +70.16% / +112.87% | −39.82% / −48.24% | −1.04% / −10.84% | −1.59% / −24.76% | +74.42% / +85.83% | −5.31% / −7.05% | −4.74% / −24.57% | 1 / 0 |
| Bounded vs stock | +54.73% / +65.02% | −38.29% / −40.02% | +4.16% / −11.69% | −2.02% / −61.60% | +50.06% / +70.18% | +4.58% / +1.21% | −0.37% / +26.99% | 1 / 1 |
| Slot vs stock | +73.17% / +67.64% | −44.99% / −41.49% | +1.31% / −6.86% | +4.23% / −29.51% | +68.40% / +80.60% | +6.76% / −6.63% | +8.33% / −31.52% | 1 / 0 |
| Slot vs bounded | +16.51% / +0.16% | −7.79% / −1.25% | −1.07% / +2.73% | −4.27% / +28.19% | +9.52% / +4.66% | −3.50% / −12.71% | −0.33% / −46.32% | 0 / 2 |
| Slot vs first | +1.15% / −12.56% | −1.89% / +8.43% | +3.74% / −2.44% | +11.70% / +17.37% | −3.09% / −3.32% | +8.32% / +3.26% | +30.16% / +20.20% | 7 / 9 |

| Records | Processes | Queries | Verified replies | Listener drops |
|---|---:|---:|---:|---:|
| [A](slot-0.json) · [comparisons](slot-summary-0.json) | 48 | 1,416,192 | 1,106,662 | 309,530 |
| [B](slot-1.json) · [comparisons](slot-summary-1.json) | 48 | 1,416,192 | 1,107,876 | 308,316 |

Every build passed the same nine ingress scenarios and held-request
controls before each series. All losses occurred at the listener in
overload. Observer drops, timed admission denials and major faults were
zero. In A, block 9 delivered 1,991 replies for stock, 1,985 for
first, 1,534 for bounded and 1,925 for slot. In B, bounded delivered
14 fewer than stock in block 2. First and slot passed all local checks
in B. Neither passed all checks in A.

The slot's primary p99 ratio to stock ranged from 0.179 to 22.536 in A
and 0.048 to 1.226 in B. Eleven of 24 individual pairs exceeded 1.05.
Median pre-run CPU pressure was 7.99% / 16.59%. Stock's median
per-process p99 was 152 µs / 2,133 µs, versus 137 µs / 167 µs for
slot. For a check on variation, compare stock with itself in adjacent
blocks (0 with 1, 2 with 3, and so on). The higher p99 exceeded the
lower by over 5% in 11 of 12 comparisons, and in all 12 after idle.
These observations describe run-to-run variation. All original pairs
and thresholds stand.

Against bounded dispatch in the same blocks, the slot improved primary
p99 by 4.27% in A and worsened it by 28.19% in B. It lost 173 and 6
additional overload replies in B blocks 3 and 7. Median anonymous
memory after idle was 1,832 KiB for both builds in both series, 68 KiB
below stock.

The [separate allocation repeat](slot-allocations.json) returned all
14,336 replies in 24 processes. For both sequential and burst traffic,
the slot reduced the estimate from 19.5 to 18.5 calls and from 30,234
to 5,874 requested bytes per reply compared with bounded dispatch.
That saves **24,360 requested bytes per reply**. Both passes agreed.
Stock used 20.5 calls and 30,290 bytes in this repeat.

## Decision

The most consistent mixed p99 result came from first poll alone. Its
primary median fell in all four mixed comparisons here. Post-idle
latency and overload losses still prevent qualification. The slot
reduced allocation volume, with no repeatable p99 benefit over the
simpler alternatives. The slot's fixed-size behavior remains unmeasured.
Use first poll and stock as the primary dedicated-host comparison.
Keep the slot as a separate allocation experiment.

These are shared-host loopback diagnostics for S15-IO-001. They confer
zero target credit and leave Q042 open. The [six target input groups](../../performance/q042-qualification-plan.json)
still require service limits, hardware, matched builds, a paired plan,
independent traffic accounting, and correctness evidence with independent
review. S15-IO-002 and the production defaults are unchanged.

## Reproduction

Use an empty private path, offline release dependencies and Rust 1.99.1.
The [transport checks](../../../tools/perf/q042/turn_checks.rs) run inside
the builder. Use the same CPUs, no custom compiler flags or allocator
overrides, and Linux user and network namespaces with loopback only.

```sh
set -eu
mkdir -p .reference
work="$PWD/.reference/udp-turn"
export TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
unshare -Urn sh -ec 'ip link set lo up; exec python3 -B "$@"' sh \
    tools/perf/q042/turn_build.py "$work"
run_turn_trial() {
    unshare -Urn sh -ec 'ip link set lo up; exec taskset -c 2,3 python3 -B "$@"' sh "$@"
}
run_turn_trial tools/perf/q042/turn_alloc.py "$work" > "$work/allocations.json"
for series in 0 1; do
    run_turn_trial tools/perf/q042/turn_trial.py "$work" "$work/run-$series" "$series"
done
unshare -Urn sh -ec 'ip link set lo up; exec python3 -B "$@"' sh \
    tools/perf/q042/slot_build.py "$work" "$work-slot"
for mode in allocations 0 1; do
    run_turn_trial tools/perf/q042/slot_trial.py "$work-slot" "$work-slot/run-$mode" "$mode"
done
python3 -B -m unittest discover -s tools/perf -p 'test_q042_turn.py'
```

The first stock build ran out of disk space before timing. It finished
with a private build cache. A second stock build in a clean archive
produced the same SHA-256 digest. Both used the locked offline release
build. Later checkout changes are outside this comparison. The
archives contain synthetic observations and build fingerprints.
The [offline checks](../../../tools/perf/test_q042_turn.py) verify the
captured records and recompute the comparisons without starting a daemon.
