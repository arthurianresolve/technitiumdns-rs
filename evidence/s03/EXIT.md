# S03 exit review

S03 remains open. This review covers the transport and dispatcher at
`5be340f779cf9088f0d02e8d6ca862e45dc789bc` on Linux x86_64 with Rust 1.99.1.
The lockfile SHA-256 is
`d68e923b49130ca8834ed85f061a91bdceda616f195ed0fd611fc1462e17ffb7`.

| Gate | Recorded result |
| --- | --- |
| UDP, TCP and ordered dispatch | Real sockets covered admission, partial frames, pipelining, peer identity, bounded shutdown and UDP-to-TCP retry. Hook registration order and terminal controller actions passed. [Ingress review](REVIEW.md) |
| Q009 recursion | Resolved for the controlled dispatcher. One permitted miss reached the resolver. Three completed refusal trials recorded zero entries. Interrupted and absent controls could not certify zero. S05 and S06 reruns remain scheduled. [Recursion review](RECURSION.md) |
| Q021 unsigned replies | Resolved. The reference and Rust matched 18 TXT byte pairs, eight service RRset cases and three SOA layouts. S07 must repeat signed response and transfer cases. [UDP budget review](UDP-BUDGET.md) |
| Q031 outbound source selection | Resolved for the transport scope. The two paired runs each matched 34 requests, 20 connection accepts per backend and six typed fresh-bind failures. The S05 and S09 reruns remain scheduled. [Paired egress review](EGRESS-PAIRED.md) |
| Trusted PROXY | Dedicated TCP and UDP endpoints passed trust and malformed-input tests on real sockets. Exact-IP trust and the v1-over-UDP distinction are scoped in the review. Original-server socket comparison and CIDR policy parity remain open. [PROXY review](PROXY.md) |
| TLS, HTTP and QUIC | Seven Rust socket and key-validation tests passed. The original C# encrypted socket comparison, HTTP/3 stream cancellation after a complete request and broader client interoperability remain open. [Encrypted listener review](ENCRYPTED.md) |
| Critical decision evidence | The optional recursion probe attributed both compiled operands and the refusal outcome per case. Validating the short-circuit completion rule and attributing the wider critical transport decisions remain open. [Decision observations](DECISIONS.md) |
| Acceptance | The functional question reviews apply to their declared scopes. The remaining transport comparison and critical decision gaps prevent S03 acceptance. |

At this revision the daemon parses the certificate and matching private key
once and shares the provider-backed identity across encrypted listeners.
The daemon clears its temporary PEM byte buffers after loading. A mismatched
pair failed during identity construction. HTTP/2 reset and DoQ STOP_SENDING
each cancelled an observed in-progress lookup before the request deadline.
Each connection successfully handled a subsequent query. An HTTP/3 request
reset during an incomplete body produced no dispatch entry.

Verification passed with 55 ordinary workspace tests, plus separate Q031
namespace runs, the Q021 paired capture, the optional recursion probe,
strict Clippy, RustSec audit, offline evidence, pinned API plan consistency, and
the Linux release package. The package was built without .NET. The package
SHA-256 is `387625d39b6dc55e8f332585c4ca0d5cf6d1461fff762e3217bd33a694c48bb1`.
