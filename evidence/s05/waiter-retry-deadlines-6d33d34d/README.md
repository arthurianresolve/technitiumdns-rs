# Retry deadlines and native waiter lifecycle at `6d33d34d`

Both `S05-WAITER-CAP` campaigns repeated their frozen schedules after the
forwarding reload refactor. The raw audits checked the retained processes
in separate loopback-only namespaces. Q025 and Q026 remain open.

## Default-worker retry

The [retry report](report.json) follows the [original schedule](inputs.json).
The [32-process parent](../waiter-deadlines-9600a22b/README.md) passed its
raw audit before the collector reused the stock and observer binaries.
The new run measured the original server first, then Rust. Eight common
controls and 48 deadline trials passed the [retry audit](../../../tools/reference/audit_waiter_retry_deadlines.py).
Each role exercised both late-response orders, all four UDP/TCP pairs
and two repetitions. The second send stayed within 1,000–1,100 ms of
the first send in every timed trial.

| Role | Timed trials | Second send range (ms) |
|---|---:|---:|
| Original | 16 | 1,000.256–1,007.172 |
| Stock Rust | 16 | 1,000.094–1,000.609 |
| Rust observer | 16 | 1,000.096–1,001.946 |

All 56 original and stock reply hashes matched with zero TTL difference.
The first caller expired while the worker continued. The surviving caller
and warm lookup received the plain retry answer. The 18 upstream DO-bit
differences remain subject to independent review. The [previous run](../waiter-retry-deadlines-17dca879/README.md)
records the earlier timing misses and the corrected driver.

## Native library

The [library report](../native-waiter-lifecycle-6d33d34d/report.json) uses
[separate inputs](../native-waiter-lifecycle-6d33d34d/inputs.json). The
[native audit](../../../tools/reference/audit_native_waiter_lifecycle.py)
checked both build overlays and all 26 processes. Ten observer runs
recorded 2,128 snapshots across waiter limits 1, 2, 4 and 512 and the
independent deadline schedule. Sixteen stock and observer runs repeated
the four lifecycle controls. The [earlier report](../native-waiter-lifecycle-1a97c394/report.json)
remains pinned. These tests cover library state only. Daemon disconnects,
mixed load, decision coverage and independent acceptance remain open.

## Offline checks

Run the three checks separately while the integrated forwarder blocks
the full replay. Each verifies the archived pairs at their recorded
revisions and checks the selected report against the current runtime.

```sh
python3 -B tools/reference/verify_waiter_deadlines.py
python3 -B tools/reference/verify_waiter_retry_deadlines.py
python3 -B tools/reference/verify_native_waiter_lifecycle.py
```
