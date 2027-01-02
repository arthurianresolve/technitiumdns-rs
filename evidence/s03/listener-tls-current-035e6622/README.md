# Historical listener TLS harness at `035e6622`

This source-stale capture is preserved for audit history and is superseded by
the [current-source requalification at `a6495687`](../listener-tls-current-a6495687/README.md).

Both reports were captured from runtime source commit
`035e6622293c420fc050de33a775727ca0bf0ef8`. Each run exercises five DoT and
DoQ listener cases twice. Across two independent builds, twenty physical
executions support four candidate pairs, including the two handshake
conditions.

The audit replay passed for both runs. The candidates remain pending
independent review and receive no accepted MC/DC credit. They do not establish
a release denominator or percentage. The previous `63a2c9c9` reports are
retained and checked as historical evidence.

Raw profiles and binaries remain in the ignored local run directories
`.reference/s03-listener-tls-current.yu_3zksq` and
`.reference/s03-listener-tls-current.4t7sm2n9`. The committed reports are
`a.json` and `b.json`.

Capture and audit commands:

```sh
python3 -B tools/decision-coverage/s03_listener_tls_current.py --target-dir /tmp/s03-source-requalification-target
cargo clean --target-dir /tmp/s03-source-requalification-target
python3 -B tools/decision-coverage/s03_listener_tls_current.py --target-dir /tmp/s03-source-requalification-target
.reference/verify-venv/bin/python -B tools/reference/verify_s03_listener_tls_harness.py --audit .reference/s03-listener-tls-current.yu_3zksq .reference/s03-listener-tls-current.4t7sm2n9
```
