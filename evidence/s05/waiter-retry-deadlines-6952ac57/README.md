# Waiter deadlines after the UDP admission change

The [parent](../waiter-deadlines-7212323b/report.json) matched all 32 reply
hashes and the [library controls](../native-waiter-lifecycle-7212323b/report.json)
checked 26 processes. The [retry report](report.json) matched all 56 reply
hashes. The maximum TTL delta was zero in both comparisons. The ten parent
and 18 retry differences in the upstream DO bit still need independent review.

The first preparation stopped before measurement because the registered
parent described the earlier daemon. Revision `6952ac57` contains both
new parents with the same runtime as `7212323b`. The complete retry
[schedule](inputs.json) used that revision. The same parents support
[38 routing processes](../../s06/native-integration-6952ac57/report.json),
[eight DoQ processes](../doq-views-6952ac57/report.json) and
[eight maintenance processes](../cache-maintenance-6952ac57/report.json).

Run `verify_waiter_deadlines.py`, `verify_native_waiter_lifecycle.py` and
`verify_waiter_retry_deadlines.py` under `tools/reference/` to replay the checks.
