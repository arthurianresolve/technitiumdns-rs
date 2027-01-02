# Current-source listener TLS harness at `a6495687`

Two independent optimized builds measured five DoT and DoQ listener cases
twice each against runtime source
`a6495687369a7cdc0669f13a57780d267bea6994`. The twenty physical executions
support four candidate pairs, including two handshake conditions. Both raw
profile audits reproduced the recorded condition mappings and application
observations.

The pairs remain candidates pending independent review and grant no accepted
MC/DC credit. They do not establish a release denominator or percentage. The
reports are [build A](a.json) and [build B](b.json). Raw profiles,
certificates and binaries remain in the ignored local run directories
`.reference/s03-listener-tls-current.rfukdrl_` and
`.reference/s03-listener-tls-current.pqpsy152`.

Reproduce with two fresh target directories:

```sh
python3 -B tools/decision-coverage/s03_listener_tls_current.py --target-dir /tmp/s03-a649-listener-tls-A
python3 -B tools/decision-coverage/s03_listener_tls_current.py --target-dir /tmp/s03-a649-listener-tls-B
.reference/verify-venv/bin/python -B tools/reference/verify_s03_listener_tls_harness.py --audit .reference/s03-listener-tls-current.rfukdrl_ .reference/s03-listener-tls-current.pqpsy152
```
