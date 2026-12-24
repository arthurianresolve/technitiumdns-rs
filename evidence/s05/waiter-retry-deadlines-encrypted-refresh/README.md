# Default-worker retry deadlines after encrypted lifecycle integration

**Freshness:** this report retains its recorded runtime. The later
[client-admission update](../../s03/CLIENT-FAIRNESS.md) at `f621db4c` requires a new
current-source replay. Default freshness checks remain enabled.

`S05-WAITER-CAP`, Q025/Q026, with retry-ID and upstream-DO observations under
`S05-FAILURE-001` and `S05-FORWARD-001`. Producer: **`b9c7f5c5`**. Native stock
and observer builds: **`6948d1ba`**, including explicit DoQ and opt-in native
DoT/DoH lifecycle implementation and HTTP-Age socket tests through `74753050`.
All **56 fresh processes** passed on VM108 in separate loopback-only namespaces.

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

The build descriptor pins the [paired encrypted-runtime report](../waiter-deadlines-encrypted-refresh/report.json)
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


Validation on this runtime: all 21 retry, 17 paired-deadline and 15 library
verifier tests passed. Three deviation-ledger and ten multi-interface UDP
tests passed, and the API-plan check passed against pinned server source.
All 56/32/26 raw processes and build parents passed audit. The full verifier
passed all three current-source waiter checks, then rejected the unchanged
`68700e9` integrated-forwarder source guard. Integrated replay, independent
review and acceptance remain open.
