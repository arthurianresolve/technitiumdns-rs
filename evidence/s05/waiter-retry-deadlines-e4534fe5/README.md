# Deadline and waiter replay after forwarding reload

The [paired parent](../waiter-deadlines-1029825c/report.json) matched all
32 reply hashes and retained ten upstream DO-bit differences. The
[library controls](../native-waiter-lifecycle-1029825c/report.json) checked
26 processes. Both use runtime `1029825c`. Commit `e4534fe5` published
the parents before the retry capture, leaving the runtime unchanged.

The [retry report](report.json) matched all 56 reply hashes with a maximum
TTL delta of zero. It records 18 upstream DO-bit differences. The first
attempt stopped when two original callers failed to attach. A fresh
original-first run passed the entire [schedule](inputs.json) and raw audit.
No observations from the interrupted run were combined with the new one.
The DO differences still need independent review.

Run `verify_waiter_deadlines.py`, `verify_native_waiter_lifecycle.py` and
`verify_waiter_retry_deadlines.py` under `tools/reference/` to replay the checks.
