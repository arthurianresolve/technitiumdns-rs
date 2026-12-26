# Resolver comparison after transport accounting changes

These captures cover the runtime through `d217494f`. Later changes to
resolver health and validation reuse require another comparison for current
qualification. The default checks still require matching runtime sources.
All independent reviews remain open.

| Report | Producer | Completed observations |
|---|---|---|
| [Native waiter lifecycle](native-waiter-lifecycle-accounting-refresh/report.json) | 427a9a95 | 26 processes, 2,128 snapshots |
| [Paired deadlines](waiter-deadlines-accounting-refresh/report.json) | 92252e56 | 32 processes, 104 replies, 32 matching stock hashes with zero TTL difference |
| [DoQ views](doq-views-accounting-refresh/report.json) | 785bff70 | 8 daemon runs, 56 replies |
| [Cache maintenance](cache-maintenance-accounting-refresh/report.json) | 785bff70 | 2 daemon and 6 library processes |
| [Native integration](../s06/native-integration-accounting-refresh/report.json) | 785bff70 | 38 daemons, 450 observations |
| [Admission and cache](admission-cache-accounting-refresh/report.json) | 785bff70 | 8 daemon runs |
| [Cache state](cache-state-accounting-refresh/report.json) | d217494f | 13 schedules, 52 trials, 72 daemons, 108 snapshots |
| [Retry deadlines](waiter-retry-deadlines-accounting-refresh/report.json) | d217494f | 56 processes, 176 replies, 56 matching paired hashes with zero TTL difference, 18 upstream DO differences |
| [Forwarding index](forwarding-index-accounting-refresh/report.json) | d217494f | 14 original controls, 480 selector rows, 769 physical exchanges, 10 candidate runs |

## Collection limits

Cache-state collection first lacked an output directory, then timed out on
a scoped TTL-zero case. One retry attempt missed waiter attachment and four
exceeded the 1,100 ms second-send limit (1,132.5442, 1,119.1466, 1,139.9106
and 1,104.3504 ms). One original forwarding control was cancelled. Host
pressure was high during collection. Its contribution is unknown.

Each affected schedule restarted in full. The reports contain complete
reruns under the existing limits. These successful reruns do not demonstrate
timing stability. The [forwarding driver](../../tools/reference/collect_forwarding_candidates.py)
checks all original controls before launching two workers and records
completion only after a successful exit and the expected log set.
Raw logs remain local. The checked reports preserve the observation scope
and the earlier digest-pinned campaigns remain independently verifiable.
