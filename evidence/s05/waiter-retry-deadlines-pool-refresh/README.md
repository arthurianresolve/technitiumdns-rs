# Default-worker retry deadlines after connection-pool changes

**Freshness:** this campaign qualifies its recorded `d66c0185` runtime only.
The later `0929a981` DoQ and `fceaca8f` native DoT/DoH lifecycle changes
require a new current-source replay.
The default verifier rejects that mismatch; historical observations remain
valid within the scope below. See the [adjudication freshness record](../COMPATIBILITY-ADJUDICATION.md#current-source-freshness).

`S05-WAITER-CAP`, Q025/Q026, with retry-ID and upstream-DO observations under
`S05-FAILURE-001` and `S05-FORWARD-001`. Producer: **`5525917f`**. Native stock
and observer builds: **`451cb1b8`**, including the `d66c0185` connection-pool
implementation and lockfile. All **56 fresh processes** passed on VM108 in
separate loopback-only namespaces.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/capture_waiter_retry_deadlines.py) ·
[Verifier](../../../tools/reference/verify_waiter_retry_deadlines.py) ·
[Raw auditor](../../../tools/reference/audit_waiter_retry_deadlines.py)

The [original campaign](../waiter-retry-deadlines/README.md) is repeated with
identical frozen inputs. Twenty original/control processes complete before
36 stock/observer processes. Eight common controls accompany the 48 deadline
trials, covering all four UDP/TCP caller pairings and both late-EDNS response
orders twice per executable. Original common-input controls still match the
retained baseline.

Deadline trials use 2,000 ms callers and omit native `worker_ms`; direct state
observes the actual 4,000 ms default. The peer observes the EDNS attempt and
plain retry at their real transaction endpoints. Release follows the first
actual caller timeout by at least 150 ms. Late `.74` sends before or after
plain `.73` completion leave the survivor and warm answer at `.73`.

All **56 original/stock paired replies** match byte-for-byte, with zero measured
TTL difference. There are **176 client replies** and **94 direct native
snapshots**. The first caller releases its receiver and permit while the
surviving worker remains. Warm selection preserves the retained object and
charge and adds no peer query. Observer client outcomes agree. The original
pending root likewise retains its surviving promise.

The first EDNS query preserves original DO=0/native DO=1 in 18 compared
profiles; both plain retries omit OPT. All 16 original deadline profiles
reuse their first DNS ID; all 32 native profiles observe distinct IDs.
Independent random draws can coincide. UDP send completion establishes the
controlled transmission, not receipt or parsing by an expired transaction.
The claims concern the measured caller and cache outcomes.

The build descriptor pins the [paired pool-runtime report](../waiter-deadlines-pool-refresh/report.json)
as this campaign's native parent, binding its checksum to the committed
producer inventory. Both native binaries and observer overlays match that
parent. The older canonical parent and report remain unchanged. The original
runner is rebuilt with SDK 10.0.405 on runtime 10.0.16 and unchanged assembly
pins. Full raw/source/build audit passes at the recorded runtime.

```sh
python3 -B tools/reference/verify_waiter_retry_deadlines.py
python3 -B -m unittest discover -s tools/reference -p test_waiter_retry_deadlines.py
python3 -B tools/reference/audit_waiter_retry_deadlines.py LOCAL_CAPTURE_DIRECTORY
```

Current-source verification requires a matching runtime. Raw packets, generated
configuration, binaries, copied sources and local paths stay private. Other
caller/worker expiry schedules, all-callers-expired retry, physical socket
cancellation, representative mixed load, structural coverage, independent
review and integrated acceptance remain open. No performance or MC/DC credit
is inferred.

Validation: the recorded-runtime worktree passed 21 retry, 17 paired-deadline
and 15 library verifier tests, plus full raw audits of the 56/32/26 processes.
After reconciliation with `fceaca8f`, three deviation-ledger and ten
multi-interface UDP tests passed; the register and adjudication checks found
89 total deviations and 80 S05 rows. The API-plan check passed against the
pinned server source. All three default current-source verifiers rejected the
runtime mismatch. The full evidence verifier stopped at that retry freshness
failure; its older integrated-forwarder guard remains unchanged.
