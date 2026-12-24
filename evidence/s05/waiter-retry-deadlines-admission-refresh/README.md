# Default-worker retry deadlines after shared client admission

Producer: **`8f9330b9`**; frozen native build parent: **`9dc5d471`**.
`S05-WAITER-CAP`, `S05-EDNS-RETRY-ID`, `S05-UPSTREAM-DO`, Q025/Q026.
All **56 fresh processes** passed collection. The complete raw audit rechecks
the actual binaries, original-first observations, sockets, timers and overlays.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/capture_waiter_retry_deadlines.py) ·
[Verifier](../../../tools/reference/verify_waiter_retry_deadlines.py) ·
[Raw auditor](../../../tools/reference/audit_waiter_retry_deadlines.py) ·
[Native build parent](../waiter-deadlines-admission-refresh/report.json)

The frozen schedule has eight controls and 48 deadline trials. All four UDP/TCP
caller pairings and both late-EDNS response orders run twice per executable.
Caller budgets remain 2,000 ms and the native shared worker uses its actual
4,000 ms default. Real peer endpoints and retry IDs remain observable.

The report retains **176 client replies**. All **56 original/stock paired reply
hashes match**, with zero measured TTL difference. The surviving caller receives
the answer and the warm read adds no peer work. Eighteen profiles retain the
explicit first-attempt upstream DO difference; both plain retries omit OPT.

The versioned descriptor binds the exact committed paired report into the
source manifest. The corrected stock build recompiles repository path packages;
its distinct observer retains the added client-waiter guard in its original
scope. The pinned original assemblies and .NET SDK 10.0.405 are unchanged.
The original, counter, pool and encrypted reports remain immutable historical
groups. Current-runtime verification remains mandatory.

```sh
python3 -B tools/reference/verify_waiter_retry_deadlines.py
python3 -B -m unittest discover -s tools/reference -p test_waiter_retry_deadlines.py
python3 -B tools/reference/audit_waiter_retry_deadlines.py LOCAL_CAPTURE_DIRECTORY
```

No process failed or retried in this campaign. Raw packets, configuration,
private paths, sources and executables remain private. Other expiry schedules,
all-callers-expired retry, physical socket cancellation, representative load,
measured structural coverage, independent review and integrated acceptance
remain open. This replay supplies only its declared schedule and transport scope.
