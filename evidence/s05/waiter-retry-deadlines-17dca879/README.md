# Default-worker retry deadlines at `17dca879`

The [report](report.json) uses the [frozen inputs](inputs.json) and the
[32-process deadline parent](../waiter-deadlines-fc809037/report.json).
The schedule measures the second send from the first caller. Earlier
attempts added a full second after receiving the upstream query. Four runs
missed the 1,100 ms ceiling at 1,103.3663, 1,118.3314, 1,100.3175 and
1,105.5957 ms. They were excluded. Both drivers now wait only for the time
remaining from the first send and recheck the monotonic clock on wakeup.

The 56-process replay and raw audit passed. Across UDP and TCP, both EDNS
reply orders and two repetitions, the 48 second sends were within the
unchanged 1,000–1,100 ms interval.

| Role | Timed trials | Second send range (ms) |
|---|---:|---:|
| Pinned original | 16 | 1,000.977–1,004.195 |
| Stock Rust | 16 | 1,000.109–1,000.687 |
| Rust observer | 16 | 1,000.096–1,000.703 |

All 56 original and stock reply hashes matched with zero TTL difference.
The 18 upstream DO differences remain visible. Worker survival and the
surviving caller's answer were checked separately. Independent review is open.

## Offline verifier cost

The verifier now shares checked packet hashes and schedule data across
the rows of one report. Each new validation reloads the fixtures and checks
the measured replies, timing, endpoint, process, source and state evidence.
A regression changes the expected packet hash between validations.

Two clean worktrees ran `python3 -B tools/reference/verify_waiter_retry_deadlines.py`
with the same reports and pinned parent inputs. The ordered retry JSON
paths and contents had SHA-256
`89e90b9a755114e0a5e46e0beac49ce4d51c83cd08e57a0d15f8e3fa24453388`.
The shared Linux x86-64 host ran Python 3.13.5 on CPU 3, with no power or
clock controls. After one warm-up per revision, six serial pairs alternated
which revision ran first. All 14 processes exited successfully with the
same summary. Elapsed times include startup, Git and filesystem work.

| Revision | Wall seconds in pair order | Median |
|---|---|---:|
| `9757d51f` | 10.278, 12.106, 9.253, 9.211, 8.012, 8.573 | 9.232 |
| `234461d5` | 1.716, 1.715, 2.744, 2.033, 1.751, 1.815 | 1.783 |

Median paired runtime ratio was 0.215. This describes offline verification
on this host only. It gives no DNS latency or deployment qualification credit.
