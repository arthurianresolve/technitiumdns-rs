> Later original-server comparisons and their limits are recorded in the [transport interoperability review](TRANSPORT-INTEROP.md).

# Encrypted DNS listener verification

The loopback observations apply to `ee4962d492f6d3f5fe98568df45d8e1ad47a06c9`.
The release dependency inventory was corrected in
`dead40ae80275cda78e19028a37edacf3006620e`. The test host was Linux x86_64,
Rust 1.99.1, with the locked default workspace features. The Cargo.lock SHA-256
is `c1e799ead7d5be2b82effc3799c935128419a2ba3639906bb5019808d841dc3f`.

| Case | Socket observation |
| --- | --- |
| S03-TLS-001 | A trusted DoT client negotiated `dot` and exchanged two framed requests using the same TLS connection. An untrusted issuer and a mismatched ALPN were rejected before dispatch. |
| S03-DOH-001 | HTTP/2 accepted both wire GET and POST on one TLS session. The seven HTTP negative cases covered invalid and duplicate query encoding, unsupported media type, declared and streamed oversize, wrong path and unsupported method. Exactly two requests reached the handler. |
| S03-DOH-002 | The same HTTP cases passed on one TLS 1.3 QUIC session with `h3` ALPN. Exactly two requests reached the handler. |
| S03-DOQ-001 | Two different questions exchanged responses on separate streams of one DoQ connection, with the response for the finished stream arriving while the other was awaiting FIN. Nonzero ID, two frames in one stream and truncated framing each closed a fresh connection with DoQ code 2 before dispatch. An HTTP/3 ALPN handshake was rejected. |
| S03-TLS-002 | Daemon process tests rejected missing TLS credentials and wildcard addresses for every encrypted listener. Invalid credentials produced no readiness output. A separate Python 3/OpenSSL 3.5.10 smoke run obtained all four encrypted listener addresses from the daemon, observed a DoT REFUSED response and matched the negotiated DoH2 ALPN. The smoke daemon stopped with exit 0 on SIGTERM. |

The tests use ephemeral certificates, exact synthetic response bytes and an
observer of handler entry and actual socket addresses. The transport handlers
echo a synthetic DNS message with the QR bit set. The process-level REFUSED
came from the real dispatcher. The current DoH policy uses a single
`/dns-query` route and disables HTTP caching. DoQ uses one framed wire request
per stream and waits for FIN before invoking the resolver.
[RFC 7858](https://www.rfc-editor.org/rfc/rfc7858.html),
[RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html),
[RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html),
[RFC 9250](https://www.rfc-editor.org/rfc/rfc9250.html)

```sh
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 build --workspace --locked --offline
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 test -p tdns-transport --test encrypted --locked --offline
cargo +1.99.1 audit --deny warnings
python3 tools/reference/verify_evidence.py
python3 tools/check_api_plan.py --server .reference/DnsServer
CARGO_NET_OFFLINE=true python3 packaging/linux/package.py
```

The workspace passed 42 tests. The first strict build of all targets exposed
an incomplete transport match in the existing UDP budget test helper. The
corrected helper compiled and all UDP budget cases passed. Cargo audit exited
zero against 1,651 advisories. The packaged binary reported `tdnsd 0.1.0`.
The first package inventory included Ring via the workspace feature graph even
though the production build did not compile it. The corrected archive lists 105
compiled packages besides the daemon, includes AWS-LC notices and excludes the
test-only certificate generator and Ring. Its SHA-256 is
`c00058d44739ec18c302f6fb48545876781765e266c41dd33cc800eb8e5117c7`.

Rustls 0.23.49 and Tokio Rustls 0.26.6 use the same explicit AWS-LC 1.19.0
provider. The resulting build includes AWS-LC sys 0.47.0 and requires a host C
compiler for that dependency. Quinn 0.11.12 provides QUIC. h2 0.4.21,
h3 0.0.9 and h3-quinn 0.0.12 provide the HTTP wire transports. The Linux
release build and archive were checked locally. Other targets and external HTTP
or QUIC implementations remain unmeasured.

S03 remains open. This record supplies Rust socket evidence and no original
server comparison. HTTP/3 stream cancellation after the request body has
finished, full interop, trusted PROXY, Q031, and critical decision attribution
remain outstanding. Q009 and Q021 retain the evidence and limits recorded in
[the ingress review](REVIEW.md).
