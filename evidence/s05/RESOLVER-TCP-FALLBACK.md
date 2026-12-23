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
the historical console log remains unavailable. The [reconstructed pair](cache-state/README.md#reconstructed-incomplete-tc-regression) now links two failures at the exact TCP-accept assertion on `c473f38` to two passes on `e3521b70`, with the exact corrected test overlaid only on the parent. Wrong-ID controls pass twice on each source. This pending robustness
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
original-observation gap for the exact fixture.

The first [exact-input native daemon replay](../../tools/reference/replay_native_tc_incomplete.py)
at source `e31eefa` received the same correlated incomplete TC packet but
returned SERVFAIL with EDE 22 and 13 before any TCP connection. Hickory's UDP
stream discarded the malformed response before its pool saw TC, so the
lookup timed out. The failed trace remains ignored in
`.reference/native-tc-incomplete-runs/run.mku2vosw/`; the earlier invalid
replay-configuration attempt is also retained. The project-owned native UDP
adapter now validates the peer, DNS ID and question, retries the identical
query over TCP for a correlated TC response, and passes only a complete TCP
reply to the resolver.

The [pre-malformed-EDE first daemon report](resolver-tc-incomplete-native-pre-ede-a.json),
[independent repeat](resolver-tc-incomplete-native-pre-ede-b.json) and
[paired comparator](resolver-tc-incomplete-native-pre-ede-pair.json) used source
`d0e631b`, which hashes the new UDP adapter, and executable SHA-256
`7935e57b40e5d16ca228ba9c32132bf29bb93c8ba09440a4afee5fb51a33a123`.
Distinct daemon processes `4116742` and `4116846` returned A TTL 60 cold and
warm, made UDP then TCP peer requests on cold and none on warm, retried the
same DNS ID, and made no late peer request in the 100 ms window. The
comparison has no differences on those observable client and peer fields;
six mutation controls were rejected. The later malformed-EDE response and
cache-admission corrections changed source files in this report's digest map,
so these files remain historical.

The [pre-final first](resolver-tc-incomplete-native-a-pre-final.json),
[second](resolver-tc-incomplete-native-b-pre-final.json) and
[pair](resolver-tc-incomplete-native-pair-pre-final.json) preserve source
`11f9b83` before the positive-EDE policy change. The [pre-scope first](resolver-tc-incomplete-native-a-pre-scope.json),
[pre-scope second](resolver-tc-incomplete-native-b-pre-scope.json) and
[paired comparison](resolver-tc-incomplete-native-pair-pre-scope.json) used committed
source `fd39f5c09bbbdb0d72a23900a80390b8de2a7eeb` and executable SHA-256
`633117144bc1b9d46c4a25f5dafa25c63e214c8e12dbc770980d19f0d563e185`.
Fresh loopback-only daemon processes `196317` and `196430` matched the
historical typed result and original observable fields exactly. The pair
again rejected six controls. Its normalized report SHA-256 values are
`74298027ab4a0de5d7b94e61773ba6a1c8c5bc1690781b746c15e8144c386558`
and `dde02933faecaffcf860adedb86cf56f87c6bf7129767b45e5a6716c48045908`;
raw observations remain ignored under `.reference/native-tc-incomplete-runs/run.dtjwyju1/`
and `run.6fjs65u8/`. The [current first](resolver-tc-incomplete-native-a.json),
[second](resolver-tc-incomplete-native-b.json) and
[pair](resolver-tc-incomplete-native-pair.json) pin source
`5252a9ae24dbe55fe48fcc114b765e3d2c41620f`. Distinct daemon PIDs
`325239` and `325372` matched the pre-scope typed result and original client
and peer fields; six controls were rejected. Current A/B report SHA-256 digests
are `fccb99b786ccc8863c141cbac6183236443de02ae4e1866c3f90243230322b5d`
and `c2d4330c13a3cfa61da3f6a0279f6a3828313efd63630720857188297deee7e3`.
Raw observations are ignored under `.reference/native-tc-incomplete-runs/run.r2z5tv7i/`
and `run.1z_xm02u/`. Direct Rust cache record metadata and its internal UDP
parse category were not observed. Independent review, broader TCP/ECS
variants and S05 integrated acceptance remain pending.

The separate [native UDP response-admission regressions](../../crates/tdns-resolver/tests/native_udp_response_admission.rs)
exercise correlated malformed non-TC packets and fully parseable wrong-question
packets with the current DNS ID. Both wait for a later valid peer response,
return its A record, and reuse it warm without new peer work. They passed
`cargo +1.99.1 test --locked --offline -p tdns-resolver --test native_udp_response_admission`
(2/2), strict Clippy and rustfmt at commit `ce5db9e`.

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
bash tools/reference/capture_native_tc_incomplete.sh
python3 -B tools/reference/replay_native_tc_incomplete.py --report evidence/s05/resolver-tc-incomplete-native-a.json
python3 -B tools/reference/replay_native_tc_incomplete.py --compare evidence/s05/resolver-tc-incomplete-native-a.json evidence/s05/resolver-tc-incomplete-native-b.json
```
