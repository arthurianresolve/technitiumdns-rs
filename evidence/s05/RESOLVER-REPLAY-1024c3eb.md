# Resolver and authority replay after the signature-expiry correction

Both producers and the [integrated forwarder](integrated-forwarder-a7330b6f/README.md)
used the same runtime after the [signature-expiry fix](denial-corpus-8564f04e/README.md).
The second producer includes the first producer's audited lifecycle and
caller deadline reports. The [previous replay](RESOLVER-REPLAY-a0e0db54.md)
retains its own source and build identities.

| Report | Producer | Checked scope |
|---|---|---|
| [Native waiter lifecycle](native-waiter-lifecycle-a7330b6f/report.json) | `a7330b6f` | 26 library processes and 2,128 snapshots |
| [Paired caller deadlines](waiter-deadlines-a7330b6f/report.json) | `a7330b6f` | 32 processes with a 6,000 ms worker deadline |
| [Default worker retries](waiter-retry-deadlines-1024c3eb/report.json) | `1024c3eb` | 48 deadline trials and eight controls |
| [DoQ views](doq-views-1024c3eb/report.json) | `1024c3eb` | Eight daemons and 56 replies |
| [Cache maintenance](cache-maintenance-1024c3eb/report.json) | `1024c3eb` | Two daemons and six library processes |
| [Native routes and referrals](../s06/native-integration-1024c3eb/report.json) | `1024c3eb` | 38 daemons across two passes |
| [Cache admission](admission-cache-a7330b6f/report.json) | `a7330b6f` | Eight daemons, 48 replies and 24 snapshots |
| [Cache state](cache-state-a7330b6f/report.json) | `a7330b6f` | 13 schedules, 52 trials, 72 daemons and 108 snapshots |
| [Forwarding index](forwarding-index-1024c3eb/report.json) | `1024c3eb` | 14 original controls and ten candidate runs |

The 32 caller-deadline and 56 retry-deadline reply pairs matched byte for
byte. The upstream DNSSEC OK (DO) flag differed in ten and 18 profiles
respectively. These differences remain pending independent review.

Both original [forwarding passes](forwarding-index-1024c3eb/inputs.json)
ran before the candidates. The index and prior scanner matched 480 selector
rows per pass. Six daemon runs checked 769 UDP exchanges each with validation
disabled. Private callbacks, encrypted forwarding, reload and representative
load remain outside this comparison.

The first deadline preparation lacked the .NET runner path. The first
DoQ preparation referenced the previous deadline report. Both stopped
before measurement. We supplied the runner and used the newly audited
deadline report for the dependent campaigns.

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

The later [current-source native waiter refresh](native-waiter-lifecycle-dff63aee/README.md)
repeats the 26-process lifecycle matrix at `dff63aee` after daemon source
changes. Earlier waiter matrices remain pinned to their own source revisions.
