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
the pinned original's default trust-chain acceptance on a deployment host
and general hostname-resolution behavior have not been observed. The isolated
`localhost` hostname-only route below
did complete. HTTP/3 forwarding, DNSSEC validation, connection reuse and
runtime trust rotation are still capability gaps. Mixed and multi-target
HTTPS routes have no matched verification yet. This is a candidate route,
not an accepted Q033 or S05 result.

## Pinned outbound HTTPS observation

The [isolated reference runner](../../tools/reference/ResolverViews/ResolverDohForwarding.cs)
uses the original Advanced Forwarding app and DnsServer at the pinned source
revisions. Its [seven inputs](resolver-doh-forwarding-inputs.json) select one
HTTPS forwarder with a concrete loopback bootstrap IP. A disposable peer
offers HTTP/2, HTTP/1.1 only, or an HTTP/2 certificate with a mismatched
name. Two more HTTP/2 cases return DNS bytes labeled `text/plain` and redirect
once to a second path. Two HTTP/2 inputs return an A record with DNS TTL 60
and an HTTP `Age` of 30 or 70 seconds. The test certificate is trusted only
inside the reference process through `SSL_CERT_FILE`; no host trust store or
production network is changed.

The [normalized reference](resolver-doh-forwarding-reference.json) compares
two captures of each input in 14 independent .NET processes per run. Run
directories `run.0nUow7` and `run.lJnqha` produced identical normalized SHA-256
`ae2fc38249424af8aecf54863cdec296637ffbc7ce0ae5f9958258e68ac3a7be`.
The comparator independently checks selected routes, loaded assembly SHA-256,
HTTP envelope and DNS wire bytes, both client replies and 11 negative
controls. Its inputs and normalized report have ordered group digest
`18472f3433d45d5d779867d3e7c5e80da3f4fbf926e6c644a9deca3c0b13a6a0`.

At TechnitiumLibrary commit `e977ca5c56e0eda080b17fcd6eb4291c108be7db`,
[`HttpsClientConnection`](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ClientConnection/HttpsClientConnection.cs#L50-L72)
creates a `SocketsHttpHandler` and sets connection callbacks without replacing
its TLS certificate-validation callback. The pinned source file has SHA-256
`214540764380ce47be4aeee8855107b75c14a4ac5cfe71d52527455280afcc70`.
This source path delegates certificate-chain trust to the .NET process defaults.
The paired synthetic capture above supplied `SSL_CERT_FILE` only to its
isolated process; the contents of a deployment's default trust store and a
publicly trusted peer were not measured.

| Peer setting | Observed peer request | Cold and warm client result |
| --- | --- | --- |
| HTTP/2 | One POST `/dns-query`, HTTP/2, DNS media type | A `192.0.2.45`, TTL 60; zero second peer requests |
| HTTP/1.1 only | One POST `/dns-query`, HTTP/1.1, DNS media type | Same A answer and warm hit |
| Wrong certificate name | Zero HTTP requests | SERVFAIL with EDE 0 and 13 on both client queries |
| `text/plain` response carrying DNS bytes | One HTTP/2 POST | A answer and warm hit |
| 307 to a second path on the same origin | Two HTTP/2 POSTs | A answer and warm hit |
| `Age: 30` on DNS TTL 60 | One HTTP/2 POST | A TTL 60 on both queries; warm hit |
| `Age: 70` on DNS TTL 60 | One HTTP/2 POST | A TTL 60 on both queries; warm hit |

## Hostname-only loopback control

The [separate input](resolver-doh-hostname-inputs.json) compares two
`localhost` HTTPS routes on the same isolated loopback peer: one with
`(127.0.0.1:53054)` and one without a bootstrap suffix. The
[normalized reference](resolver-doh-hostname-reference.json) records two
fresh captures per route in each of two invocations. Process IDs were
2863155, 2863206, 2863253, 2863301 and 2863583, 2863631, 2863678,
2863726. Both invocations produced the same normalized SHA-256
`52c1ea63c30dee9443a420afa908a30513c59b312aeaec8d90071db0bd85415e`.

Each of the eight original-server processes selected its configured route,
sent one authenticated HTTP/2 POST to the local peer and returned the same
TTL-60 A answer on cold and warm queries. The warm query made no second
peer request in the 100 ms observation window. The runner verified all four
loaded assembly digests against the S00/S04 records, and the comparator
rejected a rewritten hostname route, removed peer request, changed answer,
changed assembly digest and reused process identity. Raw captures, generated
certificates and keys remain under ignored `.reference/`.

This establishes that the pinned resolver can use a hostname-only DoH route
when `localhost` is resolvable in the isolated environment. It does not
establish external hostname bootstrap, recursive dependency behavior, DNS
leakage or fallback. Rust requires a concrete address before readiness to
avoid those unresolved states. The resulting `S05-DOH-BOOTSTRAP` difference
still needs independent approval. Reproduce with
`bash tools/reference/capture_resolver_views.sh --doh-hostname` and
`python3 -B tools/reference/verify_evidence.py`.

The original source requests HTTP/2 with a lower-version fallback. The Rust
route now negotiates HTTP/2 or HTTP/1.1 on the same source-bound authenticated
TLS stream. The frozen HTTP/1.1 and HTTP/2 daemon replays match the pinned
cold/warm A data, flags, upstream DNS ID zero and one peer request. The
HTTP/1.1 transport test also checks chunked responses and a peer without ALPN.
Using DNS ID zero in the DoH request agrees with the pinned observation and
[RFC 8484 section 4.1](https://www.rfc-editor.org/rfc/rfc8484.html#section-4.1).

The candidate returns SERVFAIL and sends no DNS payload for a wrong
certificate name, matching those observed fields. The pinned cold and warm
client replies carried EDE 0 with a .NET exception string and EDE 13. The
first query ran against a fresh isolated server, so its EDE 13 did not
describe a cached SERVFAIL; the second query's cache state was not separately
observed. The Rust client instead returns EDE 23,
`Upstream TLS certificate rejected`, to EDNS clients and no
OPT record to clients without EDNS. [RFC 8914 section 4.24](https://www.rfc-editor.org/rfc/rfc8914.html#section-4.24)
defines EDE 23 for a communication failure; [section 4.14](https://www.rfc-editor.org/rfc/rfc8914.html#section-4.14)
reserves EDE 13 for a SERVFAIL returned from cache. The candidate uses a
fixed diagnostic without endpoint or implementation-specific exception text.
This intentional `S05-TLS-CERT-EDE` deviation has a typed TLS-error control
and daemon cold/warm replay but still needs independent review. The original's
default trust-chain acceptance on a deployment host, non-loopback hostname
bootstrap and other HTTP error paths
have not been compared. Q033 also requires separate transport and validation
variation and later S06 reruns.

The pinned HTTPS client follows the measured redirect and parses the DNS body
despite `text/plain`. The Rust client rejects redirects and non-DNS response
media, and bounds the complete body. These are intentional admission
improvements recorded as pending in the
[compatibility deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
The transport regression checks 302, wrong media and an oversized declared
body over a controlled HTTP/1.1 peer. HTTP/2 receives the same shared response
validation. No reference observation of an oversized body has been claimed.

The pinned server ignores the measured HTTP `Age` values when returning and
caching the DNS answer. The Rust client instead validates one decimal `Age`
header, subtracts it from each DNS resource-record TTL with saturation at
zero, and does this before cache admission. An invalid, duplicated or
unrepresentable Age rejects the HTTP response. With `Age: 30`, the candidate
returns TTL 30 and reuses the answer with its remaining TTL. With `Age: 70`,
it returns TTL 0 and obtains a second peer answer for the next query. This is
an intentional standards improvement under
[RFC 8484 section 5.1](https://www.rfc-editor.org/rfc/rfc8484.html#section-5.1),
recorded as `S05-DOH-AGE` in the
[deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
The direct resolver regression uses the pinned query name, IDs, EDNS size,
Age values and DNS TTL on both HTTP/1.1 and HTTP/2 peers. It checks the cold
and warm TTLs, cache entry count and peer request count. A daemon HTTP/2
replay checks client reply IDs, questions, response codes, flags, A data,
Age-adjusted TTLs, absent EDE and the one-versus-two peer request count. An
HTTP/2 transport regression separately checks Age extraction through the
shared header validator. Exact client-wire equality is not expected for this
TTL deviation; independent review and Q033's other variations remain open.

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
with EDE 23 for EDNS clients and sends no DNS payload to the peer. A no-EDNS
control returns SERVFAIL without OPT. Startup tests reject a missing CA file;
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
cargo +1.99.1 test --locked --offline -p tdns-transport --test encrypted doh2_outbound_reports_age_header
cargo +1.99.1 test --locked --offline -p tdns-transport --test encrypted doh_http1_rejects_redirect_wrong_media_and_oversized_body
cargo +1.99.1 test --locked --offline -p tdns-transport response_age_requires_one_decimal_value
cargo +1.99.1 test --locked --offline -p tdns-resolver --test doh_forwarding
cargo +1.99.1 test --locked --offline -p tdns-wire --test datagram doh_age_saturates_ttls_in_each_dns_record_section
cargo +1.99.1 test --locked --offline -p tdnsd --bin tdnsd forwarding::tests::https_requires_concrete_bootstrap_and_matching_port
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_forward_002_hostname_only_doh_deviation_rejects_before_readiness
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_forward_002_http
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_forward_002_doh_age_daemon_replays_pinned_reference
```
