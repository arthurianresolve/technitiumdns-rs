# Native waiter lifecycle after connection-pool changes

**Freshness:** this campaign qualifies its recorded `d66c0185` runtime only.
The later `0929a981` DoQ and `fceaca8f` native DoT/DoH lifecycle changes
require a new current-source replay.
The default verifier rejects that source mismatch; historical observations
remain valid within the scope below. See the [adjudication freshness record](../COMPATIBILITY-ADJUDICATION.md#current-source-freshness).

`S05-WAITER-CAP`, `S05-ADMISSION-001`, `S05-ADMISSION-002` and library
cancellation under `S05-SHARING-002`, Q025/Q026. Producer/runtime source:
**`451cb1b8`**, including the `d66c0185` connection-pool implementation and
updated lockfile. All **26 fresh processes** passed on VM108.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture](../../../tools/reference/native_waiter_lifecycle.py) ·
[Verifier](../../../tools/reference/verify_native_waiter_lifecycle.py) ·
[Raw auditor](../../../tools/reference/audit_native_waiter_lifecycle.py)

Ten observer probe processes record **2,128 snapshots**. Sixteen stock/observer
control processes repeat the four existing tests twice per executable. All
snapshot fields match both the [original](../native-waiter-lifecycle/README.md)
and [counter-runtime](../native-waiter-lifecycle-counter-refresh/README.md)
campaigns after excluding process IDs. Their input and report JSON is preserved.

The same limits 1/2/4/512, actual receiver/permit attachment, rejection at the
configured cap, one-caller and all-caller future cancellation, independent
deadlines, worker survival, cache publication and warm object/charge selection
are observed. Four unchanged controls cover queue joining, worker timeout,
late peer data and dispatcher/authority publication. This remains a Linux
library API campaign, with synthetic loopback peers and default Cargo features.

Both stock and observer test executables are rebuilt with locked offline Rust
1.99.1. The copied observer changes only the test module and three `cfg(test)`
sender-handle additions in the pool. Actual binaries, compiler artifacts,
source overlays and all 26 raw profiles pass audit. Production sources are
unchanged by this replay; the host default toolchain is unchanged.

The verifier checks both prior immutable groups at their recorded sources and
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
the connection-pool runtime. Physical daemon socket cancellation, other daemon
expiry schedules, representative mixed load, structural coverage, independent
review and integrated acceptance remain open. No original-server comparison,
physical-ingress, performance or MC/DC credit is inferred from these tests.
