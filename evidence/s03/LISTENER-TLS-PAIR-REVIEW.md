# S03 listener TLS version decision

At runtime crate tree `ba968930c81b0bd774746b319a18fdaa49c6ce12`, the
[development-only runner](../../tools/decision-coverage/s03_listener_tls_cases.rs)
linked `tdns-transport` under the optimized nightly release profile. The
[collector](../../tools/decision-coverage/s03_listener_tls_cases.py) ran four
separate cases twice, retained eight raw profiles and coverage exports in the
ignored `.reference/s03-listener-tls.h2rrg9c4` directory, and replayed all eight
profiles from the retained binary. The [normalized observations](listener-tls-pairs-7ece6e7.json)
retain source, harness, collector, binary, profile and export digests.

| Case | `tls.rs:77` QUIC operand | Policy operand | `tls.rs:117` handshake guard | Application observation |
| --- | --- | --- | --- | --- |
| `S03-LISTENER-TLS-DOT-DEFAULT` | 0/1 | 0/1 | 1/0 | Synthetic TLS 1.2 DoT peer negotiated `dot`; handler received one post-handshake frame |
| `S03-LISTENER-TLS-DOQ-DEFAULT` | 1/0 | 0/0, skipped | 0/0, not called | DoQ listener bound to a concrete loopback address |
| `S03-LISTENER-TLS-DOT-REQUIRED` | 0/1 | 1/0 | 0/1 | Same TLS 1.2 DoT peer was rejected before DNS traffic; handler count zero |
| `S03-LISTENER-TLS-DOT-BAD-CLIENT` | 0/1 | 0/1 | 0/1 | Same default DoT policy rejected malformed TLS bytes; handler count zero |

Each case evaluated the same compiled `TlsIdentity::server_config` occurrence
once. The DoT default/DoQ default pair varies only the QUIC operand while
policy stays default. The DoT default/DoT required pair varies only the policy
operand while QUIC stays false. The DoT default/bad-client pair holds the TLS
policy fixed while varying handshake completion; it changes the separate
`serve_dot` guard at line 117 and the observed handler count. All three pairs
changed their named decision result, and the second trial reproduced every
operand count. The DoQ case's policy
operand was skipped, not observed false.

The version decision belongs to both `S03-EARLY` and `S03-TLS-POLICY` in the
[release source map](release-scope-candidates-a7dd593.json). Its two pairs
have one canonical owner, `S03-TLS-POLICY`, and are cross-listed as shared
evidence in `S03-EARLY`; they are not counted twice. The handshake guard pair
belongs to `S03-EARLY`. These pairs establish listener version selection and
handshake admission in the harness, not the full early-data dispatch path or
coverage in the measured `tdnsd` release binary. Independent review and
daemon occurrence reconciliation remain open. The
[six-scope status](critical-coverage-status.json) keeps the release
denominator and percentage unmeasured.

Reproduce with `python3 tools/decision-coverage/s03_listener_tls_cases.py`.
Pass the printed directory to the same script with `--replay` to recompute the
eight branch observations. The certificate, key and raw profiles stay ignored.
