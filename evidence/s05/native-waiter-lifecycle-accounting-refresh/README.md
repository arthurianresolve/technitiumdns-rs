# Native caller lifecycle after resolver accounting

For S05-WAITER-CAP, [26 fresh test processes](report.json) at `427a9a95`
repeated the [frozen inputs](inputs.json) with separate stock and observer
library test binaries. The [raw audit](../../../tools/reference/audit_native_waiter_lifecycle.py)
reconstructed 2,128 snapshots and checked the exact test overlays. The
library checks cover capacity, cancellation, deadlines and cleanup. Daemon
ingress, encrypted quotas, independent review and release coverage remain open.

Run `python3 -B tools/reference/verify_native_waiter_lifecycle.py` to check
the current run and each historical group, including the previous replication.
