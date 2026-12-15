# S03 exit review

S03 remains open. This review covers the transport and dispatcher at
`4181ecdf07c4bb2299b268e38752db80ee9a5931` on Linux x86_64 with Rust 1.99.1.
The lockfile SHA-256 is
`44cd516dc52dca224cab8372270abcf1eb565b6170e42df49f4a602c5346c9a5`.

| Gate | Recorded result |
| --- | --- |
| UDP, TCP and ordered dispatch | Real sockets covered admission, partial frames, pipelining, peer identity, bounded shutdown and UDP-to-TCP retry. Hook registration order and terminal controller actions passed. [Ingress review](REVIEW.md) |
| Q009 recursion | Resolved for the controlled dispatcher. One permitted miss reached the resolver. Three completed refusal trials recorded zero entries. Interrupted and absent controls could not certify zero. S05 and S06 reruns remain scheduled. [Recursion review](RECURSION.md) |
| Q021 unsigned replies | Resolved. The reference and Rust matched 18 TXT byte pairs, eight service RRset cases and three SOA layouts. S07 must repeat signed response and transfer cases. [UDP budget review](UDP-BUDGET.md) |
| Q031 outbound source selection | Resolved for the transport scope. The two paired runs each matched 34 requests, 20 connection accepts per backend and six typed fresh-bind failures. The S05 and S09 reruns remain scheduled. [Paired egress review](EGRESS-PAIRED.md) |
| Trusted PROXY | Dedicated TCP and UDP endpoints passed trust and malformed-input tests. Both backends enforced ordered CIDR precedence and returned five identical DNS replies. The v1-on-UDP difference is recorded. [Transport interoperability](TRANSPORT-INTEROP.md) |
| TLS, HTTP and QUIC | Eight Rust socket and key-validation tests passed. The paired DoT, DoH2, DoH3 and DoQ runs matched eight DNS replies. HTTP/3 work expires by its request deadline after response reset. Immediate post-body cancellation remains unverified. [Transport interoperability](TRANSPORT-INTEROP.md) |
| Critical decision evidence | The optional recursion probe attributed both compiled operands and the refusal outcome per case. Validating the short-circuit completion rule and attributing the wider critical transport decisions remain open. [Decision observations](DECISIONS.md) |
| Acceptance | The functional question reviews apply to their declared scopes. The remaining critical decision gaps prevent S03 acceptance. |

At this revision the daemon parses the certificate and matching private key
once and shares the provider-backed identity across encrypted listeners.
The daemon clears its temporary PEM byte buffers after loading. A mismatched
pair failed during identity construction. HTTP/2 reset and DoQ STOP_SENDING
each cancelled an observed in-progress lookup before the request deadline.
Each connection successfully handled a subsequent query. An HTTP/3 request
reset during an incomplete body produced no dispatch entry.

Verification passed with 58 ordinary workspace tests, plus separate Q031
namespace runs, the Q021 paired capture, the optional recursion probe,
strict Clippy, RustSec audit, offline evidence, pinned API plan consistency, and
the Linux release package. The package was built without .NET. The package
SHA-256 is `6d6ca10b661a0eb4a984858bc11b842bd726d9934a8e51143ac9b2379f2164ac`.
