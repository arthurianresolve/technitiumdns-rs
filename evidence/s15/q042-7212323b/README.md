# Q042 after the UDP admission fix

The [admission change](../UDP-ADMISSION-RECHECK.md) gives newly scheduled
handlers one turn to complete when the budget fills. A ready burst can
therefore reuse completed slots. When work really is outstanding, both
limits must still hold. The following runs checked the latter property.

| Isolated loopback observation | [Before](../q042-22f5589d/summary.json) | [After](summary.json) |
|---|---:|---:|
| Alternating Technitium and stock Rust pairs | 5 | 5 |
| Replies across those pairs | 5,120 | 5,120 |
| Experimental processes across ten modes | 50 | 50 |
| Replies across those processes | 59,950 | 59,950 |
| Unanswered at 17 from one IP | 50 | 50 |
| Unanswered at 129 across ten IPs | 50 | 50 |
| Successful final cold lookups | 50 | 50 |
| Additional timed reads with zero peer delta | 4,000 | 4,000 |

The release builds used Rust 1.99.1 and the locked dependencies. The
[controls](controls.json) rejected an unknown mode, terminated every mode
with work outstanding and verified ordinary restart. Two Q027 scoped
referral schedules and two [held](held-a.json) [replacement](held-b.json)
runs reproduced the difference between stale data retained downstream
and a replacement already visible upstream. The seven-second and
30-second profiles retained the old answer until the advertised lifetime
expired. The zero-second Rust control used the fresh answer immediately.

The [UDP](udp/build-environment.json) and [TCP, DoT, DoH/2 and DoQ](encrypted-and-tcp/build-environment.json)
repeats covered positive and negative answers in two views. The
[UDP](udp/negative-control.txt) and [TCP](encrypted-and-tcp/negative-control.txt)
controls detected an injected query at sample 50.

## Reproduction and limits

Use the [capture commands](../q042-fd337d68/README.md#reproduction) and
[warm-cache commands](../q042-fd337d68/README.md#warm-cache-repeat-at-a6f57f7d)
on clean checkouts of `22f5589d` and `7212323b`. Keep the stock and patched
executables separate. Both new runs used the reference host with the
seven-second profile. Keep raw traffic and build logs private. Check the
submitted summaries from the repository root with
`python3 -B tools/perf/verify_performance_campaign.py`.

Together with the [first three series](../q042-fd337d68/README.md), these
runs checked 325,350 replies across 300 processes. The initial warm-cache
checks and three repeats add 16,000 separate timed reads. These are shared
host regression results. The workload holds upstream replies deliberately
and does not measure ready-burst throughput, physical loss or capacity.
Retain ordinary sockets. The [dedicated reference and deployment
comparisons](../../../tools/perf/Q042.md) remain open.
