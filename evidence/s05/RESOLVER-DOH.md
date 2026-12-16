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

## Pinned outbound HTTPS observation

The [isolated reference runner](../../tools/reference/ResolverViews/ResolverDohForwarding.cs)
uses the original Advanced Forwarding app and DnsServer at the pinned source
revisions. Its [three inputs](resolver-doh-forwarding-inputs.json) select one
HTTPS forwarder with a concrete loopback bootstrap IP. A disposable peer
offers HTTP/2, HTTP/1.1 only, or an HTTP/2 certificate with a mismatched
name. The test certificate is trusted only inside the reference process
through `SSL_CERT_FILE`; no host trust store or production network is changed.

The [normalized reference](resolver-doh-forwarding-reference.json) compares
two captures of each input in six independent .NET processes per run. Run
directories `run.qyTlZG` and `run.rQqEZj` produced identical normalized SHA-256
`cd7621091e0fa5580facb3c38e08fec4fbc2a69c969b093ab35a92df50ab81d9`.
The comparator independently checks selected routes, loaded assembly SHA-256,
HTTP envelope and DNS wire bytes, both client replies and seven negative
controls. Its inputs and normalized report have ordered group digest
`ca907bf482c0653546a5607c562373c299eaad8e779644751d10be47e2e7a64f`.

| Peer setting | Observed peer request | Cold and warm client result |
| --- | --- | --- |
| HTTP/2 | One POST `/dns-query`, HTTP/2, DNS media type | A `192.0.2.45`, TTL 60; zero second peer requests |
| HTTP/1.1 only | One POST `/dns-query`, HTTP/1.1, DNS media type | Same A answer and warm hit |
| Wrong certificate name | Zero HTTP requests | SERVFAIL with EDE 0 and 13 on both client queries |

The HTTP/1.1 case is an observed candidate gap. The original source requests
HTTP/2 with a lower-version fallback; the current Rust route requires HTTP/2
ALPN and cannot complete that case. The next implementation step is a bounded
HTTP/1.1 exchange on the same source-bound authenticated TLS stream, followed
by a matched daemon replay. The certificate-name result supports the current
Rust rejection policy; it does not establish parity for the original's default
trust anchors or for unbootstrapped hostnames. Q033 also requires separate
transport and validation variation, exact flags, errors and later S06 reruns.

```sh
bash tools/reference/capture_resolver_views.sh --doh-forwarding
python3 -B tools/reference/verify_evidence.py
```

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

The Rust checks below are synthetic candidate observations. The matched
candidate's complete client wire, source binding, HTTP error matrix, default
trust policy, connection reuse and validation flags remain unmeasured. Vary
transport and validation independently before resolving Q033 or claiming
compatibility. Re-run the S06 local-authority integration case at its later
gate.

Reproduce the candidate checks from the repository root:

```sh
cargo +1.99.1 test --locked --offline -p tdns-transport --test encrypted doh2_outbound_authenticates_and_bounds_one_wire_exchange
cargo +1.99.1 test --locked --offline -p tdns-resolver --test doh_forwarding
cargo +1.99.1 test --locked --offline -p tdnsd --bin tdnsd forwarding::tests::doh2_requires_https_concrete_bootstrap_and_matching_port
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_forward_002_named_doh2_route_authenticates_and_keeps_warm_answer_private
```
