# S03 DoT daemon decision pairs

At pinned runtime crate tree `ba968930c81b0bd774746b319a18fdaa49c6ce12`,
the instrumented `tdnsd` release binary handled three local DoT cases in two
independent process sets. A fresh synthetic certificate and key remained in
ignored `.reference`; the normalized [record](dot-policy-daemon-pairs-6398c15.json)
contains the certificate digest but no private key.

| Case | TLS policy | Peer | Result | Measured upstream requests |
| --- | --- | --- | --- | ---: |
| `S03-DAEMON-DOT-DEFAULT` | default | TLS 1.2 with `dot` ALPN | Complete A answer | 1 |
| `S03-DAEMON-DOT-REQUIRED` | require hybrid | Same TLS 1.2 peer | Handshake rejected | 0 |
| `S03-DAEMON-DOT-BAD_CLIENT` | default | Malformed TLS bytes | Handshake rejected | 0 |

The compiled `TlsIdentity::server_config` policy operand at
`tdns-transport/src/tls.rs:77:41` evaluated once per process, `0/1` for
default and `1/0` for required hybrid. The QUIC operand at `:77:33` stayed
`0/1`. This gives one eligible `S03-TLS-POLICY` daemon release condition pair.
The separate `serve_dot` handshake guard at `tls.rs:117:24` evaluated once,
`1/0` for a valid default-policy peer and `0/1` for the malformed peer under
the **same** policy. This gives one eligible `S03-EARLY` pair. Both await
independent review. The early-data dispatch path, DoQ version branch, other
listener admission and TLS policy conditions remain open.

Replay the six ignored raw profiles using
`python3 tools/decision-coverage/s03_daemon_dot_policy.py --replay <run-directory>`.
The [offline verifier](../../tools/reference/verify_s03_dot_policy.py) checks
the pinned source and binary, application outcomes, non-target conditions,
compiled occurrences, branch counts and distinct profile digests.
