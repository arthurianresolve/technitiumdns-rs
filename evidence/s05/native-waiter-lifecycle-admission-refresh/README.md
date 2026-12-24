# Native waiter lifecycle after shared client admission

`S05-WAITER-CAP`, `S05-ADMISSION-001`, `S05-ADMISSION-002` and library
cancellation under `S05-SHARING-002`, Q025/Q026. Producer/runtime source:
**`5ab8d138`**, including explicit DoQ lifecycle, opt-in native
DoT/DoH lifecycle and HTTP-Age socket regressions through `74753050`. All
**26 fresh processes** passed on VM108.

This repeat includes the `f621db4c` client-admission runtime. It uses the
unchanged campaign configuration and inputs. The library observer retains
its existing test hooks and sender-handle additions. Historical observer
overlays remain byte-identical to their recorded forms.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/native_waiter_lifecycle.py) ·
[Verifier](../../../tools/reference/verify_native_waiter_lifecycle.py) ·
[Raw auditor](../../../tools/reference/audit_native_waiter_lifecycle.py)

Ten observer probe processes record **2,128 snapshots**. Sixteen stock/observer
control processes repeat the four existing tests twice per executable. All
snapshot fields match the [original](../native-waiter-lifecycle/README.md),
[counter-runtime](../native-waiter-lifecycle-counter-refresh/README.md) and
[pool-runtime](../native-waiter-lifecycle-pool-refresh/README.md) campaigns after
excluding process IDs. Their input and report JSON is preserved.

The same limits 1/2/4/512, actual receiver/permit attachment, rejection at the
configured cap, one-caller and all-caller future cancellation, independent
deadlines, worker survival, cache publication and warm object/charge selection
are observed. Four unchanged controls cover queue joining, worker timeout,
late peer data and dispatcher/authority publication. This remains a Linux
library API campaign, with synthetic loopback peers and default Cargo features.

Stock and observer test executables are rebuilt with locked offline Rust
1.99.1. The copied observer changes only the test module and three `cfg(test)`
sender-handle additions in the pool. Actual binaries, compiler artifacts,
source overlays and all 26 raw profiles pass audit. Production sources are
unchanged by this replay; the host default toolchain is unchanged.

The verifier checks all four prior immutable groups at their recorded sources and
requires the current report to match the committed runtime. Historical results
remain valid within their recorded scope and grant no current-runtime credit.
Numeric limits and namespace witnesses retain the strengthened type checks.

```sh
python3 -B tools/reference/verify_native_waiter_lifecycle.py
python3 -B -m unittest discover -s tools/reference -p test_native_waiter_lifecycle.py
python3 -B tools/reference/audit_native_waiter_lifecycle.py LOCAL_CAPTURE_DIRECTORY
```

No qualified process failed or retried. Raw logs, build output, copied sources,
paths, binaries and generated data stay private. Only reviewed packet-free
synthetic observations and recipes enter Git.

This restores the declared library waiter-limit/cancellation/deadline cells on
the shared client-admission runtime. Physical daemon socket cancellation, other daemon
expiry schedules, representative mixed load, structural coverage, independent
review and integrated acceptance remain open. No original-server comparison,
physical-ingress, performance or MC/DC credit is inferred from these tests.

The new frontend admission settings and their cross-protocol limit/release
schedules retain their separate [S03 evidence](../../s03/CLIENT-FAIRNESS.md).
This replay supplies only its declared waiter/transport scope. Current-source
checks remain mandatory, and independent review stays open.
