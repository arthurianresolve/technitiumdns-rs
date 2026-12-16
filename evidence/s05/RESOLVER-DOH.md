# S05-FORWARD-002 authenticated HTTPS forwarding

The native route uses the configured HTTPS URI, explicit CA PEM, a concrete
bootstrap IP and TLS certificate-name validation. It prefers HTTP/2 ALPN and
uses HTTP/1.1 when negotiated or when the peer sends no ALPN. It sends a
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
the pinned original's default trust and hostname-only admission behavior has
not been observed. HTTP/3 forwarding, DNSSEC validation, connection reuse and
runtime trust rotation are still capability gaps. Mixed and multi-target
HTTPS routes have no matched verification yet. This is a candidate route,
not an accepted Q033 or S05 result.

## Pinned outbound HTTPS observation

The [isolated reference runner](../../tools/reference/ResolverViews/ResolverDohForwarding.cs)
uses the original Advanced Forwarding app and DnsServer at the pinned source
revisions. Its [five inputs](resolver-doh-forwarding-inputs.json) select one
HTTPS forwarder with a concrete loopback bootstrap IP. A disposable peer
offers HTTP/2, HTTP/1.1 only, or an HTTP/2 certificate with a mismatched
name. Two more HTTP/2 cases return DNS bytes labeled `text/plain` and redirect
once to a second path. The test certificate is trusted only inside the reference process
through `SSL_CERT_FILE`; no host trust store or production network is changed.

The [normalized reference](resolver-doh-forwarding-reference.json) compares
two captures of each input in ten independent .NET processes per run. Run
directories `run.T0iDJ0` and `run.u1QuPI` produced identical normalized SHA-256
`cd073b8c7c536081516012ac1f35cdbcfaf2277fa144964c47d90b67a406f676`.
The comparator independently checks selected routes, loaded assembly SHA-256,
HTTP envelope and DNS wire bytes, both client replies and nine negative
controls. Its inputs and normalized report have ordered group digest
`0d929b136cad6b7b685904cb12b61bf92cc5e9dccc1592989df03cd76b0441c0`.

| Peer setting | Observed peer request | Cold and warm client result |
| --- | --- | --- |
| HTTP/2 | One POST `/dns-query`, HTTP/2, DNS media type | A `192.0.2.45`, TTL 60; zero second peer requests |
| HTTP/1.1 only | One POST `/dns-query`, HTTP/1.1, DNS media type | Same A answer and warm hit |
| Wrong certificate name | Zero HTTP requests | SERVFAIL with EDE 0 and 13 on both client queries |
| `text/plain` response carrying DNS bytes | One HTTP/2 POST | A answer and warm hit |
| 307 to a second path on the same origin | Two HTTP/2 POSTs | A answer and warm hit |

The original source requests HTTP/2 with a lower-version fallback. The Rust
route now negotiates HTTP/2 or HTTP/1.1 on the same source-bound authenticated
TLS stream. The frozen HTTP/1.1 and HTTP/2 daemon replays match the pinned
cold/warm A data, flags, upstream DNS ID zero and one peer request. The
HTTP/1.1 transport test also checks chunked responses and a peer without ALPN.
Using DNS ID zero in the DoH request agrees with the pinned observation and
[RFC 8484 section 4.1](https://www.rfc-editor.org/rfc/rfc8484.html#section-4.1).

The candidate returns SERVFAIL and sends no DNS payload for a wrong
certificate name, matching those observed fields. Its EDNS reply omits the
original's EDE 0 and 13 diagnostics. This is an open Q033 response deviation,
not an approved improvement. The original's default trust anchors,
unbootstrapped hostnames, Age header handling and other HTTP error paths have
not been compared. Q033 also requires separate transport and validation
variation and later S06 reruns.

The pinned HTTPS client follows the measured redirect and parses the DNS body
despite `text/plain`. The Rust client rejects redirects and non-DNS response
media, and bounds the complete body. These are intentional admission
improvements recorded as pending in the
[compatibility deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
The transport regression checks 302, wrong media and an oversized declared
body over a controlled HTTP/1.1 peer. HTTP/2 receives the same shared response
validation. No reference observation of an oversized body has been claimed.

```sh
bash tools/reference/capture_resolver_views.sh --doh-forwarding
python3 -B tools/reference/verify_evidence.py
```

The transport test uses a memory-generated certificate and disposable
loopback DoH server. It checks one successful wire exchange, HTTP/2 ingress,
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

The Rust tests below include matched candidate replays for the frozen
HTTP/1.1 and HTTP/2 inputs; other checks are synthetic. Complete client-wire
parity for certificate failures, source binding, the HTTP error matrix,
default trust policy, connection reuse and validation flags remain open. Vary
transport and validation independently before resolving Q033 or claiming
compatibility. Re-run the S06 local-authority integration case at its later
gate.

Reproduce the candidate checks from the repository root:

```sh
cargo +1.99.1 test --locked --offline -p tdns-transport --test encrypted doh2_outbound_authenticates_and_bounds_one_wire_exchange
cargo +1.99.1 test --locked --offline -p tdns-transport --test encrypted doh_outbound_uses_bounded_http1_when_h2_is_unavailable
cargo +1.99.1 test --locked --offline -p tdns-transport --test encrypted doh_http1_rejects_redirect_wrong_media_and_oversized_body
cargo +1.99.1 test --locked --offline -p tdns-resolver --test doh_forwarding
cargo +1.99.1 test --locked --offline -p tdnsd --bin tdnsd forwarding::tests::https_requires_concrete_bootstrap_and_matching_port
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_forward_002_http
```
