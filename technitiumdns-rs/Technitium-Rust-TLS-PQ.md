# TLS post-quantum key exchange

## Implemented policy

The AWS-LC rustls provider prefers `X25519MLKEM768` and retains classical
fallback by default. `tdnsd --tls-require-hybrid` restricts TLS listeners and
encrypted forwarders to `X25519MLKEM768` and TLS 1.3. Classical-only and TLS
1.2-only peers fail the handshake.

The flag covers native `--resolver-config` DoT and DoH routes, including
defaults, conditional rules and named forwarders. Native DoT and HTTP/2 DoH
forwarders support opt-in capped ECS. Each ECS variant reuses its route's
TLS configuration, including certificate and hostname verification. UDP/TCP
and iterative routes keep their configured transports. [Capped ECS over HTTP/2](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md#capped-ecs-over-http2)

Legacy `--forwarding-config` DoT, DoH and DoQ use the same required-hybrid
policy. Library callers can select `TlsKeyExchangePolicy::RequireHybrid` for
`TlsIdentity`, `TlsTrust`, `DoqTrust` and
`Setup::read_with_tls_policy`. Existing constructors retain provider defaults.
Legacy trust digests include the policy. Each native setup owns its route
backends, caches and in-flight work, so it cannot share answers with another
setup using a different TLS policy.

This controls key exchange. Classical certificates still supply classical
identity authentication. The locked rustls and AWS-LC versions accept ML-DSA
certificates, but independent certificate-chain interoperability remains a
release gate. Negotiated-group telemetry, operational certificate rotation and
non-Linux native platform-verifier evidence remain open.

## Evidence and remaining gates

[Native TLS policy evidence](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/NATIVE-TLS-HYBRID-CANDIDATE.md)
records the startup rejection and subsequent daemon checks for these cases.

- `S03-PQ-TLS-001`: local ML-DSA-44 identity with hybrid TLS 1.3.
- `S03-PQ-TLS-002`: provider-default hybrid negotiation and classical fallback.
- `S03-PQ-TLS-003`: required hybrid rejects a classical-only peer.
- `S03-PQ-TLS-004`: CLI policy reaches listeners and native resolver setup.
- `S03-PQ-TLS-005`: real native DoT/DoH peers verify negotiated group and TLS
  version across default, conditional and named routes, plus DoT ECS variants.
  Controls reject classical-only, TLS 1.2-only, wrong-name and untrusted peers;
  default-policy fallback and ordinary UDP forwarding also pass.
- `S03-PQ-TLS-006` checks TLS 1.3 handshake flights and successful P-384-only TLS 1.2 negotiation through the default DoT and HTTP/2 DoH listener configurations. [Rust regression](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-transport/src/tls.rs)

Required hybrid TLS passed the capped DoH ECS trial. The [signed DoH matrix](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md#signed-ecs-across-upstream-address-families)
at `32ebddc` crossed IPv4 and IPv6 ECS options with IPv4 and IPv6 upstream
sockets. Clients used IPv4 loopback. The trial checked 192 stock replies
across Rust and the pinned server. The Rust observer recorded 96 cache
selections. The [two-view BIND trial](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#algorithm-18-with-ecs-and-two-policy-views)
also exercised both ECS families on IPv6 DoT and DoH/2 with algorithm 18.
The [signed zero-cap comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-SIGNED-ECS-ZERO-CAP-5747C30.md)
measured a pinned-server refetch where Rust reused a covering answer.
The [six signed ECS profiles at `0ffdc971`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/integrated-forwarder-0ffdc971/README.md)
repeated overlap, exact-source and zero-cap checks over DoT and DoH/2.
Q043 remains open for the other route and validation combinations and
independent review.

These are local candidate checks. Historical S03 acceptance and integrated
S05/S06 acceptance remain separate. The compatibility deviation is pending
independent review; release MC/DC coverage remains unmeasured.

The [release-profile harness](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/RELEASE-PAIR-REVIEW.md) ran `S03-TLS-POLICY-001/002` twice with synthetic certificates. It recorded three eligible pairs for the hybrid group policy, TLS version selection and trust digest partitioning. The default policy negotiated with classical-only TLS 1.3 and TLS 1.2 peers. Required hybrid rejected both. These observations apply to the instrumented transport library. Daemon attribution and independent review remain open.

### P-384 listener compatibility

Keep P-384 in the default key-exchange groups. Two loopback runs using OpenSSL
3.5.10 exercised 36 handshakes each over DoT and HTTP/2 DoH on Linux x86-64.
The original used the [S00-pinned assemblies](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s00/review-2026-12-15/reproduction.json)
and .NET 10.0.16. The Rust daemon was built at
[`b89e258`](https://github.com/arthurianresolve/technitiumdns-rs/commit/b89e258e7ead0ce611c9c87b1ba2ef31367d5ed4)
with Rust 1.99.1 and locked rustls 0.23.49. A second Rust build used
[Numa's group list](https://github.com/razvandimescu/numa/blob/b3d2e3c1d38fcff844bc2660e037a5752fa1ab5a/src/tls.rs#L58-L64).
The runs verified the test certificate and hostname and agreed across both listeners.

| Client offer | Pinned C# original | Rust provider default | Rust with Numa groups |
| --- | --- | --- | --- |
| TLS 1.3, X25519 share and P-384 advertised | X25519 on the first flight | P-384 after `HelloRetryRequest` | X25519 on the first flight |
| TLS 1.2, X25519 and P-384 advertised | X25519 | P-384 | X25519 |
| P-384 only, TLS 1.2 or 1.3 | P-384 | P-384 | Handshake failure |
| X25519 only, TLS 1.2 or 1.3 | X25519 | X25519 | X25519 |

The TLS 1.3 retry adds one round trip. Network latency and client prevalence
remain unmeasured. P-384-only is an explicit requirement in some TLS profiles,
including [RFC 9151 §5.1](https://www.rfc-editor.org/rfc/rfc9151.html#section-5.1).

The [24 December server policy review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/TLS-FIRST-FLIGHT.md)
found that [rustls 0.23.49](https://github.com/rustls/rustls/releases/tag/v/0.23.49)
ranks P-384 ahead of X25519 independently of provider order. Its client-side
selector cannot change server selection. The reviewed upstream development
revision exposes a server selector with key-share information. Adoption
awaits a supported release and review of its MSRV and dependencies.

Keep P-384 fallback and hybrid preference. For `S03-PQ-TLS-006`, repeat the
pinned DoT and HTTP/2 DoH comparison with the mixed classical offer, P-384
alone on TLS 1.2 and 1.3, X25519 alone and hybrid alone. Check an advertised
hybrid group without an initial share separately. Repeat the default and
required-hybrid controls in `S03-PQ-TLS-002/003`, including rejection of
classical-only offers under required-hybrid policy.

The [native pool tests](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/POOL-LIFECYCLE.md#native-route-configuration)
exercise source binding, TLS identity, certificate rejection, required-hybrid
policy and capped ECS with and without explicit connection settings. Keep
these upstream checks separate from listener first-flight negotiation.

## DNSSEC boundary

The project-owned Hickory `0.26.4` patch verifies candidate ML-DSA-44 DNSSEC
signatures under algorithm 18. A separate [algorithm-19 candidate](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md)
adds draft-07 MTL proof verification and independent wire tests; it does not
add signing or establish production readiness.
The [Rust replay at `0ffdc971`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/DNSSEC-REPLAY-0FFDC971.md) passed the
[42-workload algorithm suite](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-algorithms-0ffdc97.json)
and [55-scenario policy suite](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-policy-0ffdc97.json)
twice each. The same runtime completed the BIND, PowerDNS and MTL fork trials. Policy routes included hybrid DoT
and capped ECS. The [named-anchor controls](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md#isolated-named-trust-anchors)
cover isolated anchors and anchors with a trusted enclosing parent.
The [S05 handoff](Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff)
lists the remaining validation and integration checks.

The [earlier source-bound route replays](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-INTEGRATED-18-CANDIDATE.md)
cover valid/bogus algorithm-18 chains and large-answer UDP truncation followed
by TCP retry. The historical [26-workload replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md)
adds DNSKEY/leaf expiry, signed denial and the shared DNSKEY RRset correction.
The [historical 32-workload dual-chain replay at `63f278f`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-DUAL-CHAIN-63F278F.md)
adds ordinary classical/PQ alternatives and valid/invalid PQ-only DS controls.
The [source-bound rerun at `66f2fb9`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-32-WORKLOAD-66F2FB9.md)
passed all 32 workloads twice after the later resolver and cache changes;
its typed case outcomes equal the earlier dual-chain candidate.

Scoped interoperability evidence already includes the [PowerDNS/BIND vector
check](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-EXTERNAL-VECTOR-C6E631A.md), [BIND signed-zone
wire check](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-WIRE-D314651.md), [KSK-anchored BIND
resolver route](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-RESOLVER-CANDIDATE.md), [signed
parent-DS adapter check](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-DS-CHAIN-CANDIDATE.md)
and [seven-scenario live parent-DS route](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md).
The [pinned BIND reproduction](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#ipv6-encrypted-forwarding-and-pinned-bind-reproduction) covers encrypted forwarding. The [PowerDNS Authoritative comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-POWERDNS-AUTHORITY.md) covers signed UDP/TCP service. The [BIND rollover trials](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-KSK-VIEWS-921E83B.md) exercised algorithm-18 KSK transitions with NSEC3 in two views over hybrid DoT and HTTP/2 DoH. [Cross-zone trials](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-CROSS-ZONE-0EAD5A3.md) exercised aliases and denial. Combining cross-zone policy changes with rollover, applicable original comparisons and independent review remains open.
Review the observed any-valid-signature dual-chain behavior separately from
the opt-in authenticated-DS require-PQ policy and its remaining transition tests. Broader current-source
integration and independent S05/S06 acceptance remain open.

Unsupported-only algorithms retain the ordinary insecure-delegation rule;
a supported DS with no matching valid DNSKEY or signature is bogus. S10 covers authoritative
signing and key rollover. S15 governs production capability claims.
These DNSSEC observations do not extend TLS key-exchange or certificate
evidence. See the [PQ DNSSEC assessment](Technitium-Rust-PQ-DNSSEC.md).
