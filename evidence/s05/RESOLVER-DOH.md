# S05-FORWARD-002 authenticated DoH2 route candidate

The native route uses the configured HTTPS URI, explicit CA PEM, a concrete
bootstrap IP, TLS certificate-name validation and HTTP/2 ALPN. It sends a
DNS wire query as an HTTP POST with `Accept` and `Content-Type` set to
`application/dns-message`. Connection setup and the complete HTTP exchange
share one deadline. Query and response DNS bodies are bounded to 65535 bytes.
A response must have a successful HTTP status, the DNS media type and no
non-identity content encoding. TLS, HTTP and response failures do not fall
back to unencrypted DNS. The endpoint and CA file are checked before daemon
readiness. The configured CA file is a public trust anchor, not a private key;
the active trust set remains fixed until restart.

The URI, certificate name and trust-file SHA-256 digest are part of the
cache and in-flight work key, along with the transport, peer and private route
namespace. A warm answer therefore cannot cross a different endpoint or
trust policy. The explicit trust and concrete bootstrap requirements are
[potential compatibility deviations](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv):
the pinned original's admission and trust behavior has not been observed.
HTTP/1.1 and HTTP/3 forwarding, DNSSEC validation, connection reuse and
runtime trust rotation are still capability gaps. Mixed and multi-target
DoH2 routes have no matched verification yet. This is a candidate route,
not an accepted Q033 or S05 result.

The transport test uses a memory-generated certificate and disposable
loopback DoH2 server. It checks one successful wire exchange, HTTP/2 ingress,
certificate-name rejection and oversized-query rejection. The daemon test
loads a synthetic named HTTPS route, checks a cold answer and a new-ID warm
answer without another peer DNS request in a 100 ms window, then starts a
separate daemon with a wrong certificate name. That daemon returns SERVFAIL
and sends no DNS payload to the peer. Startup tests reject a missing CA file;
parser tests reject unsupported schemes, userinfo, hostname-only routing,
bootstrap port mismatch and a missing path before a query.
A resolver test keeps one shared cache and namespace across three route
objects. The first URI has one cold peer exchange and a warm hit; a second
URI causes a second peer exchange; an untrusted CA on the first URI fails
TLS rather than reusing either cached answer.

These are Rust candidate observations only. The original's response bytes,
transport selection, source binding, HTTP errors, certificate policy, EDE,
cache reuse and validation flags remain unmeasured. Capture the pinned
original with the same controlled peer and vary transport and validation
independently before resolving Q033 or claiming compatibility. Re-run the
S06 local-authority integration case at its later gate.

Reproduce the candidate checks from the repository root:

```sh
cargo +1.99.1 test --locked --offline -p tdns-transport --test encrypted doh2_outbound_authenticates_and_bounds_one_wire_exchange
cargo +1.99.1 test --locked --offline -p tdns-resolver --test doh_forwarding
cargo +1.99.1 test --locked --offline -p tdnsd --bin tdnsd forwarding::tests::doh2_requires_https_concrete_bootstrap_and_matching_port
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_forward_002_named_doh2_route_authenticates_and_keeps_warm_answer_private
```
