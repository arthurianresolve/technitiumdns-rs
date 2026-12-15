# S02 functional acceptance

Codex reviewed S02 on 2026-12-15 UTC. The tested implementation is
`419ef5c85149ebf7d9e8614db6726514fa387faf` on Linux x86_64 with Rust 1.99.1
and the default workspace features. The Cargo lockfile SHA-256 is
`6e5430811068874ba30433414efbc1535410b34067b6b30e3ba441c08c696c42`.
This record supersedes the [earlier progress review](REVIEW.md).

| Exit assertion | Reviewed observation |
| --- | --- |
| TTL pilot and held-out boundaries | 24/24 pilot outcomes and 26/26 boundary outcomes matched the frozen expectations in debug and release. A separate 16,384-value fixed xorshift stream passed format-parse round trips. |
| Q021 fixture preparation | Three independently constructed SOA layouts preserved the expected names, numeric fields and following record. The shifted length control failed. Eighteen TXT fixtures cover the one-byte boundary at six EDNS configurations. Q021 stays open until observed on S03 sockets and rerun in S07. |
| Private and unknown RDATA | Six original Technitium writer cases were captured in two independent process runs. Rust matched all six full RR byte sequences, checked the typed ANAME/FWD/APP fields, rejected private RDATA for ordinary replies and preserved opaque type 65003. Scope and byte digests are recorded in the [private fixture manifest](private-records/reference.json). |
| Legacy envelope and bounded import | Recognized DZ2, DZ3 and DZ4 prefixes. Two original record-writer fixtures matched SOA serial, owner, A address, TTL and early disabled flags. Prefixes, record budget overflow, unsupported metadata and trailing bytes failed without returning partial zones. Inputs were unchanged. The reader imports DZ2 and DZ3 with record metadata v1. DZ4 body and later nested state remain explicit gaps for subsequent authority and migration work. [Legacy fixture manifest](legacy-zone/reference.json) |
| Malformed input and retention | Deterministic mutations of the DNS compression and EDNS fixtures completed without a panic. Additional tests cover truncated private fields, unsupported APP versions and malformed lengths. Packet and typed-record debug formatters omit payloads. |
| Actual decisions | The optional [decision observation](decisions.json) compared ordinary Rust 1.99.1 and separate nightly-instrumented builds against the same three TTL and ten envelope outcomes. The production TTL formatter has two singleton checks. Case 015 took the zero return, and cases 018/019 evaluated each of the five unit thresholds. The reported loop counts are totals and do not distinguish individual iterations. |

The Hickory 0.26.4 parser rejected the zero-length opaque RR regression in an
ordinary reply. The corrected decoder uses Hickory's section reader on this
specific failure and admits only unknown types with empty RDATA. A known A
record with zero RDATA still fails. [RFC 3597 sections 3 and 5](https://www.rfc-editor.org/rfc/rfc3597.html)

The typed FWD codec retains old flags and extension bytes for offline export.
The reference canonical writer drops the extension and emits omitted fields
with defaults. Non-ASCII FWD and invalid UTF-8 APP fields fail typed decoding,
while opaque access preserves the bytes. These differences are scoped to
migration and typed validation. The tests do not establish forwarding policy,
live zone publication or behavior of unsupported legacy versions.

Legacy decision sites remain separate from TTL. The optional probe observed
both outcomes of the marker, nested version, signed-count conversion and
budget checks. Outer version dispatch, record info versions, truncation through
`?` and other unobserved conditions remain inventory items. The collector emitted
zero native MC/DC records. No release MC/DC percentage is claimed. The secure
transport and real-socket conditions belong to S03 and later.

Reproduction from the repository root:

```sh
bash tools/reference/capture_private_records.sh
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 test --release --locked --offline -p tdns-wire -p tdns-legacy
python3 tools/reference/verify_evidence.py
python3 tools/check_api_plan.py --server .reference/DnsServer
python3 tools/decision-coverage/s02.py
```

The maintainer should reopen affected checks when the original pins, DNS
adapter, fixture bytes or supported legacy layouts change. S03 starts with
bounded UDP/TCP ingress and the request context. No DNS, DHCP or cluster service
was started for this S02 verification.
