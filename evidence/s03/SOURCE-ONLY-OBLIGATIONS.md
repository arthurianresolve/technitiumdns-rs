# S03 source decisions absent from the nightly release branch map

This is a source review at runtime crate tree
`ba968930c81b0bd774746b319a18fdaa49c6ce12`, Linux x86_64 with default
features. The [release map](release-scope-candidates-a7dd593.json) supplies
candidate branch coordinates, not a complete condition inventory. These
constructs remain critical obligations even where the LLVM export has no
branch record. No row below receives condition-pair or release coverage
credit. Other source-only constructs across the six scopes still require
classification.

| Scope and source | Decision or error exit missing from mapped branch coordinates | Required observation |
| --- | --- | --- |
| `S03-UDP-DEST` · `udp_destination.rs:17,19` | `Destination::new`: local-address `?` and packet-info setup `?` | Successful and failed socket introspection or setup; identify feasible kernel failure paths separately |
| `S03-UDP-DEST` · `udp_destination.rs:32,45,47` | `Destination::receive` and `send`: wildcard/concrete I/O `?` exits | Attribute I/O success and failure to the compiled occurrence |
| `S03-UDP-DEST` · `udp_destination.rs:57-63` | Packet-info setup `match` on IPv4 versus IPv6, each `setsockopt?` | Both families and setup failure where feasible |
| `S03-UDP-DEST` · `udp_destination.rs:88,97` | Readiness and `recvmsg` `?` exits | Success, cancellation and socket/kernel error |
| `S03-UDP-DEST` · `udp_destination.rs:104-117` | Peer address: present, IPv4, IPv6 or missing; final `ok_or_else?` | Each family and malformed/missing peer outcome |
| `S03-UDP-DEST` · `udp_destination.rs:119-147` | Ancillary parse `?`, control-message IPv4/IPv6/other match, missing destination `?` | Valid families, malformed control and missing destination |
| `S03-UDP-DEST` · `udp_destination.rs:156-160` | Receive result success, `WouldBlock` retry and other error arms | Attribute one invocation of each result |
| `S03-UDP-DEST` · `udp_destination.rs:189-231` | Write readiness `?`, send-family match, `sendmsg` result, success/`WouldBlock`/other error arms | Both families, one retry and error outcomes, with peer and reply-source checks |
| `S03-UDP-DEST` · `ingress.rs:172-180` | `tokio::select!` cancellation/completion/receive arms, `active.finish?`, and receive success/invalid-data/other-error match | Distinguish cancellation, task completion and each receive result |
| `S03-UDP-DEST` · `ingress.rs:280-285` | `canonical_peer` IPv6-family `let-else` and IPv4-mapped `if let` are separate decisions. The former compound let-chain skipped its mapped operand on IPv4, so the family pair had no fixed mapped operand. | [Three default-feature release-daemon cases](canonical-peer-condition-pairs.md) map both outcomes for each compiled condition at two invocations per request (kernel peer and listener destination). Independent review passed for both pairs; the historical full-release denominator remains open. |
| `S03-TLS-POLICY` · `backend.rs:488-490` | `matches!(target.mode, Mode::Tls \| Mode::Https).then(...)` and `transpose()?` select TLS setup and propagate its error; no branch record in the selected daemon export | Plain, DoT and DoH routes, plus invalid TLS setup; attribute the source occurrence before claiming release coverage |

The UDP table identifies the source-only constructs behind the ten mapped
`udp_destination.rs` branch locations and the two ingress source locations.
It does not classify the full `tdns-transport` call graph or every helper
outside these ranges. The [D02/D05 harness pairs](udp-destination-harness-pairs-2ea9ffb.json)
address two mapped conditions only.
