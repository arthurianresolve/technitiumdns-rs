# Concurrent UDP receipt and queue loss

The [first two schedules](README.md) sent each complete burst before
draining nine client sockets. A third CPU now drains replies while the
driver sends saturation and overload bursts. This changes timing, so each
new schedule has a fresh baseline. **No variant passed the full rule.**
Production integration remains deferred.

The [concurrent driver](../../../tools/transport/udp_concurrent_trial.py)
uses the original query bytes, destinations, IDs, response checks, 100 ms
window after the last send, quiet tail, warm-up, low load and recovery.
CPU 0 sends, CPU 1 runs the adapter and CPU 2 receives bursts in a separate
process. Burst timing includes input generation and synchronization between
bursts. The receiver timestamps each response on arrival. The driver
correlates bytes, peer, source, ID and latency after receipt. The program
checks the receiver exit, every adapter exit and each socket's cumulative
drop count by endpoint before and after each phase. Loss must reconcile
with Linux UDP counters, missing replies and listener send totals.

Both schedules used the same executable as the prior runs, the driver at
`650d6bab` and 12 paired samples per candidate. The [first run](concurrent.json)
overlapped other build activity. For the [replication](quiet-start.json),
four checks five seconds apart found no cargo, rustc or cc1 process and
Linux CPU pressure `some avg10` below 1% at each check. This criterion
applied only at startup. Host-wide CPU pressure during measured processes
was 6.98% and 4.77% of elapsed time respectively. Both runs used a shared
host. Keep all samples separate. The [summary](concurrent-summary.json)
reports the observed ratio ranges and drop totals.

| Schedule | Mode | Median replies/s | Paired throughput | Low p99 ratio | CPU ratio | Worst extra loss |
|---|---|---:|---:|---:|---:|---:|
| First | copy | 40,284 | baseline | — | — | — |
| First | reuse | 62,319 | 1.5773 | 1.1296 | 0.9231 | 2,107 |
| First | in-place | 59,435 | 0.9799 | 0.9085 | 0.9231 | 2,876 |
| First | single | 34,324 | 1.0322 | 1.2625 | 0.9258 | 1,399 |
| First | grouped | 88,507 | 1.2537 | 1.0293 | 0.8949 | 1,552 |
| Replication | copy | 102,035 | baseline | — | — | — |
| Replication | reuse | 117,403 | 1.0428 | 0.7941 | 0.9129 | 1,362 |
| Replication | in-place | 116,926 | 1.1076 | 0.9217 | 0.9167 | 375 |
| Replication | single | 115,649 | 1.1207 | 0.9747 | 0.9129 | 123 |
| Replication | grouped | 114,935 | 1.1096 | 0.8003 | 0.9083 | 1,088 |

During the first run the listener dropped 10,076 saturation and 30,544
overload datagrams. Clients dropped 6,117 overload replies. In the replication
all nine clients had zero drops across all 60 processes. The listener dropped
3,421 saturation and 9,821 overload datagrams. No low-load or recovery
request went unanswered. Each process passed the three malformed controls.

The single mode combines receive batching, an in-place echo and reusable
send metadata with one datagram per sendmmsg call. In the replication it
lost 617 datagrams in total against 3,043 for copy, but pairs 10/12 and
50/52 each lost 123 extra saturation datagrams. Grouped mode lost 1,088
extra overload datagrams in pair 20/22. The largest apparent speed gains
include timeout penalties in the baseline. Grouped throughput ratios ranged
from 0.292 to 20.666 on the first schedule and 0.600 to 1.591 on replication.
The results support testing bounded receive queue capacity and the simpler
single-send path on a dedicated host. They establish no reliable daemon
speedup. No prior percentage is added to these measurements.

Use the [original build and pinned binary](README.md#reproduction) and a
fresh output file for every run. The offline check verifies the frozen
digests, recomputes both summaries and rejects five mutations per concurrent
schedule, including a listener/client swap that preserves total loss.

```sh
taskset --cpu-list 0,1,2 python3 tools/transport/udp_concurrent_trial.py --collect .reference/concurrent-new.json
python3 tools/transport/udp_concurrent_trial.py .reference/concurrent-new.json
python3 tools/transport/check_udp_reply_evidence.py
```
