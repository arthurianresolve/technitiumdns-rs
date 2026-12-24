# Paired caller deadlines after resolver accounting

For S05-WAITER-CAP the observer at `92252e56` forwards the client identity
through the accounting wrapper. The frozen stock daemon at `427a9a95` has the
same runtime. Both use the fixture-root feature. The [inputs](inputs.json)
retain the previous eight controls and 24 deadline trials across UDP and TCP.

All 32 fresh processes passed the [raw audit](../../../tools/reference/audit_waiter_deadlines.py).
The [report](report.json) records 104 replies. All 32 paired original and
stock reply hashes matched with zero TTL difference. Ten profiles retain
the upstream DO difference. The observer remains separate from stock.
Independent review, additional expiry schedules and release coverage remain open.

Run `python3 -B tools/reference/verify_waiter_deadlines.py` to check this
snapshot and all preceding pinned groups.
