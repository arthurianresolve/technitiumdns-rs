# S05-FORWARD-003 explicit DoH FIN after reply sharing

Eight new Rust processes at `444859f0` exercised TLS 1.2 and 1.3, both with
default connection handling and with reuse. Each run used a separate network
namespace and the same [locked MSRV build](qualification.json). The daemon
digest was checked after every run. The four original observations were
[frozen independently](../doh-fin-original-72762412/reference.json) at
`74dd6c9e` and retained byte for byte.

The [comparison](comparison.json) verifies 72 replies, 48 complete POSTs,
12 FIN commands and 24 silent warm reads across all 12 processes. Every
candidate matched the original EDE 0 and 13 diagnostics. The
[execution record](execution.json) identifies the sources, timings and
per-run digests. Replay with `python3 -B tools/reference/verify_doh_fin_comparison.py`.

The [previous comparison](../doh-fin-comparison-d063d3e0/README.md) retains
its own qualification. Q033 remains open for other routes and failure
boundaries. These observations confer no load, MC/DC or independent review credit.
