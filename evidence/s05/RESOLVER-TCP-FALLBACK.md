# S05-FORWARD-002 UDP TC to TCP variant

The first project-owned forwarding path now retries a correlated upstream UDP
response with TC set over TCP to the same configured peer. It sends the same
query bytes, including transaction ID and ECS, with the two-byte TCP length
field, reads one bounded frame and validates the complete response before
shaping or caching it. [RFC 7871 §7.3](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3)
calls for a TCP retry when a response with ECS is truncated; [RFC 7766
§8](https://www.rfc-editor.org/rfc/rfc7766.html#section-8) specifies the DNS
TCP message length field. The transport uses `OutboundSources::connect_tcp`
and the original caller deadline. A reply still carrying TC, carrying a
different ID, or claiming a frame shorter than the DNS header is rejected
without cache admission.

A UDP response with the matching transaction ID, response bit, QUERY opcode
and TC bit may omit the rest of a claimed answer section. The resolver now
retries the original query over TCP when full decoding of such a packet
fails; it still validates the complete TCP reply before client delivery or
cache admission. A malformed UDP packet with another ID cannot start that
retry. The `incomplete_correlated_tc_reply_still_retries_over_tcp` regression
failed on revision `c473f38` at the TCP-accept assertion after a one-second
wait, then passed with the correction. The wrong-ID control observed no TCP
connection in its 50 ms window and completed from a later valid UDP reply.
The failing run used an unstaged new test and has no immutable run log, so
the paired-run link remains a reproduction gap. This pending robustness
choice is `S05-TC-INCOMPLETE` in the
[compatibility deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
The [pinned original-server capture](resolver-tc-incomplete-reference.json)
now covers the same incomplete-TC condition with a separate synthetic A
fixture. Its UDP peer reply has the matching transaction ID and TC bit, claims
one answer, and stops after the question. `DnsDatagram.ReadFrom` records
`System.IO.EndOfStreamException`; the original server retries the same DNS ID
over TCP, accepts the complete A answer with TTL 60, and returns it to the
cold client. The second client receives the cached A at TTL 60 with no new
peer request. Direct `CacheZoneManager` inspection found the A at TTL 60;
the 100 ms post-reply observation found no late UDP or TCP peer request. Two
independent .NET 10.0.405 processes in fresh loopback-only namespaces agreed,
and the comparator rejected ten deliberate mutations. The actual loaded
DnsServerCore, TechnitiumLibrary.Net, ApplicationCommon and BouncyCastle
assembly SHA-256 values match the pinned inventories. Raw packets remain in
ignored `.reference/resolver-tc-incomplete-runs/` directories. This closes the
original-observation gap for the exact fixture; source-bound Rust daemon
comparison and independent adjudication are still pending.

The [resolver peer tests](../../crates/tdns-resolver/tests/tcp_fallback.rs)
use a disposable UDP socket and TCP listener on the same loopback port. A
truncated UDP reply triggers exactly one TCP query with the same encoded DNS
payload; the complete A answer and upstream ECS scope `/32` reach the client.
A new-ID warm lookup returns that answer with zero new UDP or TCP peer calls
through separate 50 ms windows. Three malformed TCP controls reject wrong ID,
continued TC and an 11-byte frame. A peer that accepts TCP and stalls past
the original 750 ms caller budget yields `TimedOut`, admits no cache entry
and releases the stream.

The [daemon process test](../../crates/tdnsd/tests/process.rs) also sends a
truncated UDP reply to the opt-in daemon and then a full TCP answer on the
same peer port. The client receives the full A answer with TC clear; its warm
lookup makes no additional UDP or TCP peer request. These are Rust candidate
observations. ECS variants, TCP source binding, connection reuse, multiple
peers, signed responses and failure diagnostics remain unverified. S05
acceptance remains open.

The first full workspace test run passed, but strict Clippy rejected an
unnecessary `ClientSubnet::clone()` in the new test because that type is
`Copy`. The test now copies the value directly. The focused three-case TCP
fallback test, strict Clippy, 65 offline evidence tests and API plan checker
passed on the rerun. The workspace build and test suite passed before this
test-only correction. The resolver then released its UDP socket immediately
after the UDP reply; the focused resolver and daemon fallback tests and strict
Clippy passed after that resource-lifetime change. The locked offline full
workspace test suite was repeated and passed after the socket release.

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver --test tcp_fallback
cargo +1.99.1 test --locked --offline -p tdnsd --test process truncated_upstream_udp_reply_uses_tcp_before_answering_client
cargo +1.99.1 build --locked --offline --workspace
cargo +1.99.1 test --locked --offline --workspace
cargo +1.99.1 clippy --locked --offline --workspace --all-targets -- -D warnings
python3 -B tools/reference/verify_evidence.py
python3 tools/check_api_plan.py --server .reference/DnsServer
bash tools/reference/capture_resolver_tc_incomplete.sh
python3 -B tools/reference/compare_resolver_tc_incomplete.py --report evidence/s05/resolver-tc-incomplete-reference.json
```
