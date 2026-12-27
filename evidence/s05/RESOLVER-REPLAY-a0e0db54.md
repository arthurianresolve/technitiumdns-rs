# Resolver and authority replay after the DNSSEC lifetime correction

Both producers and the [integrated forwarder](integrated-forwarder-d91aae8d/README.md)
used the same runtime after the [validation lifetime fix](denial-corpus-647fc959/README.md).
The second producer includes the first producer's audited lifecycle and
caller deadline reports. The [previous replay](RESOLVER-REPLAY-57dc821a.md)
retains its own source and build identities.

| Report | Producer | Checked scope |
|---|---|---|
| [Native waiter lifecycle](native-waiter-lifecycle-d91aae8d/report.json) | `d91aae8d` | 26 library processes and 2,128 snapshots |
| [Paired caller deadlines](waiter-deadlines-d91aae8d/report.json) | `d91aae8d` | 32 processes with a 6,000 ms worker deadline |
| [Default worker retries](waiter-retry-deadlines-a0e0db54/report.json) | `a0e0db54` | 48 deadline trials and eight controls |
| [DoQ views](doq-views-a0e0db54/report.json) | `a0e0db54` | Eight daemons and 56 replies |
| [Cache maintenance](cache-maintenance-a0e0db54/report.json) | `a0e0db54` | Two daemons and six library processes |
| [Native routes and referrals](../s06/native-integration-a0e0db54/report.json) | `a0e0db54` | 38 daemons across two passes |
| [Cache admission](admission-cache-d91aae8d/report.json) | `d91aae8d` | Eight daemons, 48 replies and 24 snapshots |
| [Cache state](cache-state-d91aae8d/report.json) | `d91aae8d` | 13 schedules, 52 trials, 72 daemons and 108 snapshots |
| [Forwarding index](forwarding-index-a0e0db54/report.json) | `a0e0db54` | 14 original controls and ten candidate runs |

The 32 caller-deadline and 56 retry-deadline reply pairs matched byte for
byte. The upstream DNSSEC OK (DO) flag differed in ten and 18 profiles
respectively. These differences remain pending independent review.

Both original [forwarding passes](forwarding-index-a0e0db54/inputs.json)
ran before the candidates. The index and prior scanner matched 480 selector
rows per pass. Six daemon runs checked 769 UDP exchanges each with validation
disabled. Private callbacks, encrypted forwarding, reload and representative
load remain outside this comparison.

All nine campaigns passed their raw audits. The results provide no
representative-load, structural coverage or acceptance credit.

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
