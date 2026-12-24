# Single UDP receive after idle

**Prioritise fixed receive batching with reusable payload storage for a
dedicated-host daemon trial.** It exceeded 5% paired median throughput
in four new concurrent schedules. It met the complete adapter rule in
two. Neither a larger listener queue nor switching receive methods after
idle gave a repeatable advantage. Keep the existing daemon path.

## S03-UDP-BATCH-004

The [patch](../../../tools/transport/udp_adaptive.patch) uses recvmsg
with reusable ancillary storage for the first packet and after WouldBlock,
then recvmmsg while the socket stays ready. It never waits to fill a batch.
Both batched modes copy into one reusable payload vector and use the same
destination-aware sendmsg. The control uses recvmsg and a fresh copy.
All three use the same 16-packet scheduling cap and the default 212,992-byte
receive queue. The [collector](../../../tools/transport/udp_adaptive_trial.py)
rotates three modes through 12 forward/reverse blocks per schedule. Each
trio supplies its own baseline. Retain all 24 ratios per comparison.

[Run A](run-0.json) and [run B](run-1.json) used source parent
`cfcae463cc609a9c6f5bf7960514404ec877202b` plus the recorded trial files
on 24 December 2026. Both ran the same binary. The [workload, environment,
thresholds and reproduction](../udp-queue-evaluation/README.md#method-and-reproduction-for-both-follow-ups)
match the queue experiment. Host CPU pressure during measurements was
1.21% and 1.39%. Both locked release binaries in this follow-up and the
queue trial rebuilt byte for byte. Both standalone Rust tests passed for
each variant of the adapter.

| Schedule | Mode | Median replies/s | Paired throughput | Low p99 | CPU | Worst extra loss | Pass |
|---|---|---:|---:|---:|---:|---:|---|
| A | Copy | 126,085 | — | — | — | — | Baseline |
| A | Fixed reuse | 133,456 | 1.0699 | 1.0249 | 0.9045 | 0 | Yes |
| A | Adaptive reuse | 133,526 | 1.0593 | 1.0556 | 0.9000 | 1,271 | No |
| B | Copy | 124,278 | — | — | — | — | Baseline |
| B | Fixed reuse | 132,451 | 1.0707 | 1.0531 | 0.9091 | 295 | No |
| B | Adaptive reuse | 133,594 | 1.0692 | 0.9912 | 0.9000 | 1,380 | No |

The [summary](summary.json) compares adaptive directly with fixed reuse.
Throughput ratios were 0.9948 and 1.0084. Adaptive increased loss in
four and six pairs respectively against fixed reuse. All 144 processes
exited zero with correct response identities and recovery. No client
socket dropped a reply. All losses reconciled to listener queue drops.
In B, fixed reuse lost 295 saturation packets in process 0 against zero
in control 2. That one pair fails the rule despite much lower total loss.

## What accounts for crossing 5%?

The [original 3.1%](../udp-batch-evaluation/README.md) already included
receive batching and payload reuse. Concurrent draining reduces exposure
to client queue limits. The fresh comparisons also differ in binary,
scheduling and host activity. They cannot establish an incremental gain
from concurrency alone. Fixed reuse reduced median attempted receives
from 16,667.5 to 4,737 in A and 16,635 to 5,042 in B. It preserves the
ordinary send path. No in-place echo or grouped send is needed for these
throughput results.

Timeouts can inflate individual ratios. Fixed reuse ranged from 0.966 to
14.934 in A and 0.117 to 5.102 in B. As a sensitivity check, the table
shows the median when neither process lost any saturation packets. This
post hoc diagnostic never changes the decision. The first two rows come
from the [queue trial](../udp-queue-evaluation/README.md).

| Default-queue fixed reuse | All pairs | Saturation-loss-free pairs | Median in that subset | Full rule |
|---|---:|---:|---:|---|
| Queue A | 12 | 11 | 1.0595 | Failed p99 |
| Queue B | 12 | 12 | 1.0750 | Passed |
| Adaptive trial A | 24 | 22 | 1.0691 | Passed |
| Adaptive trial B | 24 | 21 | 1.0701 | Failed p99 and loss |

These are synthetic loopback adapter measurements. Before adoption, repeat
with a dedicated host, a controlled offered rate and real daemon handlers.
Retain concurrent client receipt, per-socket drops and all existing limits.
Check bounded buffer return on cancellation and overload, deadline behavior,
fairness, per-interface reply identity, IPv6 scope, counters, fallback,
memory and allocator cost. Q042 and S03 acceptance remain open.
