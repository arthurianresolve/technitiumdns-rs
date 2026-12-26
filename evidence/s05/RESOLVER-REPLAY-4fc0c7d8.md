# Resolver and authority replay after the denial corrections

The stock daemon built at `8c282fed` and the producers below have matching
runtime inputs. The source checks include the crate and vendor trees,
workspace manifest and lockfile, toolchain, Cargo configuration and source
checker. Each report binds the producer and its actual build parents.
The [accounting reports](ACCOUNTING-REFRESH.md) remain historical.

| Report | Producer | Reconstructed observations |
|---|---|---|
| [Native waiter lifecycle](native-waiter-lifecycle-56227688/report.json) | `56227688` | 26 library processes and 2,128 snapshots |
| [Paired caller deadlines](waiter-deadlines-bfd3ce04/report.json) | `bfd3ce04` | 32 processes and 104 replies |
| [Default worker retries](waiter-retry-deadlines-4fc0c7d8/report.json) | `4fc0c7d8` | 56 processes and 176 replies |
| [DoQ views](doq-views-4fc0c7d8/report.json) | `4fc0c7d8` | Eight daemons and 56 matching client replies |
| [Cache maintenance](cache-maintenance-4fc0c7d8/report.json) | `4fc0c7d8` | Two daemons and six library processes |
| [Native routes and referrals](../s06/native-integration-4fc0c7d8/report.json) | `4fc0c7d8` | 38 daemons and two passes of 161 routing and 64 referral replies |
| [Cache admission](admission-cache-8c282fed/report.json) | `8c282fed` | Eight daemons, 48 replies and 24 snapshots |
| [Cache state](cache-state-d08ea0f9/report.json) | `d08ea0f9` | 52 trials, 72 daemons and 108 snapshots |
| [Forwarding index](forwarding-index-4fc0c7d8/report.json) | `4fc0c7d8` | 14 original controls and ten candidate runs, including six daemon runs with 769 exchanges each |

## Differences and limits

All 32 paired client replies matched byte-for-byte in the 6,000 ms worker
schedule, as did all 56 in the default-worker retry schedule. The maximum
TTL difference was zero in each. Upstream queries differed in the DNSSEC OK
bit in ten and eighteen comparisons respectively. Both retry response
orders preserved the surviving caller and the warm answer.

The forwarding comparison used the [frozen inputs](forwarding-index-4fc0c7d8/inputs.json)
and the [original-first driver](../../tools/reference/collect_forwarding_candidates.py).
Original controls ran serially. Only after both original passes agreed did
two workers run the candidates. At `712e9def` the raw audit reconstructed
all 480 selector rows per pass and 102 distinct daemon identities. The index,
prior scanner and observer matched client bytes, selected peers and the 385
upstream queries per run. Rust internal callbacks remain unmeasured.
The physical schedule used UDP with validation off.

The [original timing failures](ACCOUNTING-REFRESH.md#collection-limits) and
[concurrent stale CNAME result](integrated-forwarder-8c282fed/README.md#timing-and-reproduction)
remain relevant to timing review. The serial reruns establish outcomes under
the frozen schedules. They provide no representative load, timing stability
or coverage credit. All independent decisions remain open.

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
