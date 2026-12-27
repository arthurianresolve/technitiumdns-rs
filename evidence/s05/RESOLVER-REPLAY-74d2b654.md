# Resolver and authority replay after the ECS stale-answer fix

The [integrated build](integrated-forwarder-06127c1f/build.json) at
`06127c1f` has the same runtime inputs as both producers below. The
original fix at `5d958d51` and its published cherry-pick at `79e55d3b`
are both in the history. The second producer includes the verified
lifecycle and caller-deadline reports required by the retry comparison.

| Report | Producer | Checked scope |
|---|---|---|
| [Native waiter lifecycle](native-waiter-lifecycle-5d958d51/report.json) | `5d958d51` | 26 library processes |
| [Paired caller deadlines](waiter-deadlines-5d958d51/report.json) | `5d958d51` | 32 processes with a 6,000 ms worker deadline |
| [Default worker retries](waiter-retry-deadlines-74d2b654/report.json) | `74d2b654` | 48 deadline trials and eight controls |
| [DoQ views](doq-views-74d2b654/report.json) | `74d2b654` | Eight daemons and 56 replies |
| [Cache maintenance](cache-maintenance-74d2b654/report.json) | `74d2b654` | Two daemons and six library processes |
| [Native routes and referrals](../s06/native-integration-74d2b654/report.json) | `74d2b654` | 38 daemons across two passes |
| [Cache admission](admission-cache-5d958d51/report.json) | `5d958d51` | Eight daemons, 48 replies and 24 snapshots |
| [Cache state](cache-state-5d958d51/report.json) | `5d958d51` | 13 schedules, 52 trials, 72 daemons and 108 snapshots |
| [Forwarding index](forwarding-index-74d2b654/report.json) | `74d2b654` | 14 original controls and ten candidate runs |

The [forwarding inputs](forwarding-index-74d2b654/inputs.json) are unchanged.
Both original passes ran before the candidates. The index and prior scanner
matched 480 selector rows per pass. Six daemon runs checked 769 UDP
exchanges each with validation disabled. Private callbacks, encrypted
forwarding, reload and representative load remain outside this comparison.

The cache-state replay ran serially. The [four concurrent runs](integrated-forwarder-06127c1f/README.md)
exercise the changed-CNAME schedule separately. An interrupted deadline
capture and a retry without the .NET runner were excluded. The complete
replacement run passed the raw audit. All campaigns retain their original
review status. These results grant no acceptance or performance credit.

## Verification

Run the following offline from the repository root. Each default check
requires the current runtime and retains separate digest checks for earlier
evidence. The captures used isolated loopback peers. Raw logs, build
directories, test keys and observer checkouts stay local.

```sh
python3 -B tools/reference/verify_native_waiter_lifecycle.py
python3 -B tools/reference/verify_waiter_deadlines.py
python3 -B tools/reference/verify_waiter_retry_deadlines.py
python3 -B tools/reference/doq_views_evidence.py
python3 -B tools/reference/cache_maintenance_evidence.py
python3 -B tools/reference/native_integration_evidence.py
python3 -B tools/reference/verify_forwarding_index.py
python3 -B tools/reference/verify_admission_cache_refresh.py
python3 -B tools/reference/verify_cache_state_refresh.py
```
