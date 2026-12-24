# Native waiter lifecycle after shared client admission

Producer/runtime source: **`1c88bd371d5967749ec42e8526723ad12ebc74c4`**.
`S05-WAITER-CAP`, `S05-ADMISSION-001/002` and library future cancellation under
`S05-SHARING-002`, Q025/Q026. All **26 fresh processes** passed. Ten observer
processes record **2,128 snapshots**; sixteen stock/observer control processes
repeat four existing tests twice per executable.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/native_waiter_lifecycle.py) ·
[Verifier](../../../tools/reference/verify_native_waiter_lifecycle.py) ·
[Raw auditor](../../../tools/reference/audit_native_waiter_lifecycle.py)

The ordered role/mode/repetition schedule and every non-PID snapshot equal the
[encrypted-runtime campaign](../native-waiter-lifecycle-encrypted-refresh/README.md).
Limits 1/2/4/512, actual waiter/receiver attachment, rejection at capacity,
one-caller and all-caller cancellation, independent deadlines, worker survival,
cache publication and warm object/charge selection remain observed. The four
unchanged controls cover queue joining, worker timeout, late peer data and
dispatcher/authority publication. Expected schedules and observations were not
regenerated from candidate output.

This refresh includes the [S03 client-admission runtime](../../s03/CLIENT-FAIRNESS.md)
and the complete current crate snapshot, including the development UDP example.
Library callers have no encrypted-client task-local scope. The campaign therefore
checks preservation of native pool behavior for those callers, not the new
per-client encrypted quota. The separate S03 daemon/socket cases exercise that
quota, warm-hit bypass and another client's progress.

The stock and observer executables were rebuilt with locked offline Rust
1.99.1 in a detached development checkout. The observer changes only its test
module and three `cfg(test)` sender-handle additions in the pool. Actual binary
digests, source overlays, compiler artifacts, namespace witnesses and all 26
raw process logs passed audit. No qualified process failed or retried. Production
sources and host toolchain defaults were unchanged.

The default verifier now requires this current source-bound record. The original,
counter, pool and encrypted campaigns remain immutable historical groups and
receive no current-runtime credit. Regression controls retain rejection of
substituted binaries, bad attachments, boolean counts, incomplete phases,
unqualified namespaces, changed source and false approval. Current-source
rejection remains enabled.

```sh
python3 -B tools/reference/native_waiter_lifecycle.py --prepare NEW_WORK --target SEPARATE_TARGET
python3 -B tools/reference/native_waiter_lifecycle.py --collect NEW_WORK
python3 -B tools/reference/audit_native_waiter_lifecycle.py NEW_WORK
python3 -B tools/reference/verify_native_waiter_lifecycle.py
PYTHONPATH=tools/reference python3 -m unittest test_native_waiter_lifecycle
```

Raw logs, copied sources, binaries and generated data remain under ignored
`.reference/native-waiter-client-admission-refresh` and its separate target.
Only packet-free synthetic observations and source/build identities are submitted.

This restores the stated library capacity, cancellation and deadline cells for
the client-admission runtime. The [paired deadline](../waiter-deadlines-admission-refresh/README.md),
[default-worker retry](../waiter-retry-deadlines-admission-refresh/README.md),
[DoQ view](../doq-views-admission-refresh/README.md),
[cache-maintenance](../cache-maintenance-admission-refresh/README.md) and
[native routing/referral](../../s06/native-integration-admission-refresh/README.md)
scopes now have separate current-source refreshes. The independently audited
[library replication](../native-waiter-lifecycle-admission-refresh/README.md)
at `5ab8d138` produces identical binaries and non-PID snapshots; both reports
are retained and checked. Physical socket cancellation, other expiry schedules,
representative load, structural coverage, independent review and integrated
S03/S05/S06 acceptance remain open. No original comparison, performance,
physical-ingress, MC/DC or approval credit is inferred.
