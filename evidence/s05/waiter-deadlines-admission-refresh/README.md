# Paired caller deadlines after shared client admission

`S05-WAITER-CAP`, Q025/Q026. Producer/runtime source: **`9dc5d471`**, including
explicit DoQ lifecycle, opt-in native DoT/DoH lifecycle and the HTTP-Age socket
regressions through `74753050`. All **32 fresh processes** passed on VM108 in separate loopback-only namespaces.

This repeat includes the `f621db4c` client-admission runtime. It uses the
unchanged campaign configuration and inputs. The paired observer preserves
the added client-waiter permit in its original lexical scope. Historical
observer overlays remain byte-identical to their recorded forms.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/capture_waiter_deadlines.py) ·
[Verifier](../../../tools/reference/verify_waiter_deadlines.py) ·
[Raw auditor](../../../tools/reference/audit_waiter_deadlines.py)

The [frozen campaign](../waiter-deadlines/README.md) is repeated with identical
inputs. Twelve original/control processes complete before 20 stock/observer
Rust processes. All four UDP/TCP caller pairings run twice per executable.
Both callers have 2,000 ms limits; the native worker budget remains 6,000 ms.
Peer release follows the first actual timeout reply by at least 150 ms while
the first peer attempt is still live.

All **32 original/stock paired replies** match byte-for-byte, with zero measured
TTL difference. The matrix retains **104 client replies** and **54 direct native
snapshots**. The first caller releases only its receiver and permit; the
survivor and shared worker remain, then the warm read selects the retained
cache object and charge without another peer query. Observer client outcomes
agree. Original promises again go from two to one on the same pending root.

Stock and observer daemons are rebuilt with locked offline Rust 1.99.1 and
the explicit fixture-roots feature. The development-only observer changes only
its two private resolver source copies. Original assembly pins, SDK 10.0.405
and runtime 10.0.16 remain unchanged. Actual binaries, source overlays, compiler
artifacts and all 32 raw profiles pass audit.

All four earlier report/input groups remain immutable. The verifier checks them
at their recorded sources and requires this report's stock and observer
runtime snapshots to match the committed runtime. Current capture/audit
freshness checks remain enabled; historical verification grants no current credit.

```sh
python3 -B tools/reference/verify_waiter_deadlines.py
python3 -B -m unittest discover -s tools/reference -p test_waiter_deadlines.py
python3 -B tools/reference/audit_waiter_deadlines.py LOCAL_CAPTURE_DIRECTORY
```

The [earlier rejected attempt](../STOCK-BUILD-ISOLATION.md) exposed stock/observer
build-cache substitution. A complete new capture followed the corrected stock
build and early isolation checks; the fresh run had no failed or retried process.
All 12 repository path artifacts compiled for stock, and stock emitted no
observer-state events. Raw packets, configuration, copied
sources, local paths and binaries stay private. Production sources are unchanged
by this replay. Other expiry/cancellation schedules, representative mixed load,
structural coverage, independent review and integrated acceptance remain open.
This replay supplies its declared deadline/transport scope; it confers no
performance, general observer-noninterference or MC/DC credit.

The new frontend admission settings and their cross-protocol limit/release
schedules retain their separate [S03 evidence](../../s03/CLIENT-FAIRNESS.md).
This replay supplies only its declared waiter/transport scope. Current-source
checks remain mandatory, and independent review stays open.
