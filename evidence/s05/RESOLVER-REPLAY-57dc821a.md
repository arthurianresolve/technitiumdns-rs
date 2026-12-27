# Resolver and authority replay after resource reporting changes

The [forwarder](integrated-forwarder-608c18b5/README.md) and all nine
campaigns used the same runtime inputs. The second producer includes
the first producer's audited lifecycle and caller deadline reports.
The [earlier replay](RESOLVER-REPLAY-74d2b654.md) remains pinned to
its original builds.

| Report | Producer | Checked scope |
|---|---|---|
| [Native waiter lifecycle](native-waiter-lifecycle-608c18b5/report.json) | `608c18b5` | 26 library processes |
| [Paired caller deadlines](waiter-deadlines-608c18b5/report.json) | `608c18b5` | 32 processes with a 6,000 ms worker deadline |
| [Default worker retries](waiter-retry-deadlines-57dc821a/report.json) | `57dc821a` | 48 deadline trials and eight controls |
| [DoQ views](doq-views-57dc821a/report.json) | `57dc821a` | Eight daemons and 56 replies |
| [Cache maintenance](cache-maintenance-57dc821a/report.json) | `57dc821a` | Two daemons and six library processes |
| [Native routes and referrals](../s06/native-integration-57dc821a/report.json) | `57dc821a` | 38 daemons across two passes |
| [Cache admission](admission-cache-608c18b5/report.json) | `608c18b5` | Eight daemons, 48 replies and 24 snapshots |
| [Cache state](cache-state-608c18b5/report.json) | `608c18b5` | 13 schedules, 52 trials, 72 daemons and 108 snapshots |
| [Forwarding index](forwarding-index-57dc821a/report.json) | `57dc821a` | 14 original controls and ten candidate runs |

The [forwarding inputs](forwarding-index-57dc821a/inputs.json) are unchanged.
Both original passes ran before the candidates. The index and prior scanner
matched 480 selector rows per pass. Six daemon runs checked 769 UDP
exchanges each with validation disabled. Private callbacks, encrypted
forwarding, reload and representative load remain outside this comparison.

The cache-state replay ran serially. The DoQ, cache maintenance and
routing captures used the newly qualified parent reports. The first
DoQ preparation stopped at the stale parent check. The first admission
build stopped because the target directory was missing. Both were
repeated after correcting the setup.

Two incomplete retry captures sent the second caller at 1,100.94 ms
and 1,121.70 ms, beyond the 1,100 ms upper bound. Both were excluded.
A fresh serial run on one CPU passed all 56 process checks and the raw
audit with unchanged timing limits. The 56 paired reply hashes matched
and 18 upstream DO differences remain for review.

All campaigns remain pending independent review. The loopback results
provide no representative-load, structural coverage or acceptance credit.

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
