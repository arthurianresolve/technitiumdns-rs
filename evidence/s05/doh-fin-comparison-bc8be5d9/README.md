# S05-FORWARD-003 upstream FIN on the schema-seven runtime

Eight Rust daemons from the [locked build](qualification.json) at
`bc8be5d9` ran in separate loopback namespaces. Default and reused HTTPS
connections each ran twice with TLS 1.2 and twice with TLS 1.3. The four
[original captures](../doh-fin-original-72762412/reference.json) stayed
byte-identical. Each shutdown left zero live TLS connections.

The [comparison](comparison.json) covers 72 replies, 48 complete POSTs,
12 FIN commands and 24 silent warm reads across all 12 processes. Diagnostics
matched the original EDE 0 and 13 results. Replay the [execution record](execution.json)
with `python3 -B tools/reference/verify_doh_fin_comparison.py`.

The [prior run](../doh-fin-comparison-4d5426ec/README.md) retains its own
scope. Other routes, load, Q033 closure and independent review remain open.
