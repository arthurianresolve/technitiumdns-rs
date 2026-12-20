# Post-quantum DNSSEC readiness and adoption

## Current status

The current candidate test matrix covers DNSSEC algorithms 14 through 19.
Algorithms 14 (ECDSA P-384) and 15 (Ed25519) validate a synthetic signed
chain, and reject a corrupted signature. Hickory `0.26.4` maps 16 (Ed448),
17 (SM2/SM3), 18 (ML-DSA-44) and 19 (MTL-ML-DSA-44) to `Algorithm::Unknown`;
no daemon capability should be advertised for any of those four. Candidate
tests exercise unsupported-only and mixed DS sets and unsupported RRSIGs for
16 through 19 as separate identifiers in
[`pq.rs`](../tools/resolver-spike/src/validation_trials/pq.rs). That is
adapter evidence only. A source-bound `tdnsd` route replay remains required
before claiming the behaviors are integrated.

The current DNSSEC default must retain Hickory's unsupported-algorithm
semantics. RFC 4035 §5.2, “Authenticating Referrals,” says that if the
validator supports none of the algorithms in an authenticated DS RRset, there
is no supported authentication path and the child is treated like an
authenticated insecure delegation. RFC 6840 §5.2 extends that treatment to
unsupported DS digest types; RFC 6840 §5.11 says validators should accept any
single valid path. A mixed DS RRset may therefore validate through a
supported entry. An unsupported RRSIG beneath an otherwise supported DS path
cannot satisfy that path. These rules do not provide post-quantum protection. A user who
requires ML-DSA protection needs an authenticated algorithm-18 path and a
working verifier, not merely a successful lookup or an AD bit from an
unrelated classical path.

RFC 9715 §3.2 is about UDP requestors: it recommends a maximum payload no
larger than the minimum of local/interface/network limits and 1,400 bytes,
while allowing a smaller limit; it also recommends dropping fragmented
responses at the firewall and eventually trying another transport when
responses are lost to fragmentation. Response sizing is in §3.1. The Rust
forwarder advertises 1,232 bytes and its UDP adapter retries correlated
truncated responses over TCP in
[`backend/udp.rs`](../crates/tdns-resolver/src/backend/udp.rs). This is a
useful base for large DNSSEC records, but a synthetic 2,420-byte RRSIG case
must verify the full daemon route, TCP retry, size limits and DNSSEC result.
The application generally cannot distinguish an IP-fragmented datagram after
the host network stack reassembles it; firewall-level fragment policy
belongs to deployment operations.

## External implementation and deployment evidence

The IANA registry assigns 18 to ML-DSA-44 and 19 to MTL-ML-DSA-44. Both have
`MAY` values for signing and validation use and implementation. The registry
references individual drafts; it does not establish a finalized IETF
standard, interoperable deployments, or a product's build-time support.
Algorithm 19 is a distinct Merkle tree ladder construction and must remain a
separate capability.

PowerDNS offers a concrete implementation pattern. At pinned source commit
[`3c046737`](https://github.com/PowerDNS/pdns/tree/3c046737bd0f18543d325cc30071b9f393c033db),
its Auth and Recursor code contain an OpenSSL-backed algorithm-18 engine.
Feature detection checks for `NID_ML_DSA_44`; build information reports
`libcrypto-mldsa44`; signer and Recursor test code is conditionally enabled.
The engine handles the 1,312-byte public key and 2,420-byte signature sizes.
This is useful evidence of build-gated capability reporting, explicit wire
sizes and separate signing and validation tests. It does not show algorithm
19 support. Its test signer fixture cites draft `-02`, while the current IANA
entry cites `-03`, so interoperability should be checked against current
vectors before copying fixtures. PowerDNS dnsdist exposes TLS session
counters, but the inspected metrics do not report the negotiated key-exchange
group; connection counts alone cannot show whether hybrid TLS was used.

Cloudflare reports that 1.1.1.1 validates ML-DSA-44 and handles the large
responses through truncation and TCP retry. The report's downgrade protection
is a local policy: when authenticated DS data signals an algorithm-18 path,
the resolver requires at least one valid ML-DSA-44 path and rejects a
classical-only fallback. This is stricter than ordinary “any one valid path”
validation. It is an option to evaluate after algorithm-18 verification is
implemented, not a default compatibility change. Cloudflare also says the
root, most TLDs and registrars had not migrated, so validating algorithm 18
does not imply an end-to-end post-quantum chain.

The [Brandefense migration guide](https://brandefense.io/pqc/migration/email-and-dnssec/)
is secondary context rather than a DNSSEC protocol specification. Its useful
distinction is that encrypted email faces harvest-now/decrypt-later
confidentiality exposure, while DNSSEC's PQ migration is about future
signature forgery and has a larger coordination and packet-size burden. Its
DNSSEC section reinforces the 18/19 distinction, current Cloudflare evidence,
and the limited root/TLD migration. Use primary IANA, IETF, implementation and
operator sources for normative or capability claims.

The [dnstest.dev PQ page](https://dnstest.dev/post-quantum/) presents a
valuable readiness test pattern: pair a valid algorithm-18-only zone with an
invalid algorithm-18-only zone, add valid and broken classical/PQ dual-path
cases to distinguish reachability from actual PQ validation, and include a
classical-invalid control. Its [main catalog](https://dnstest.dev/) adds
expired RRset and DNSKEY signatures for algorithms 8, 10, 13, 14, 15, 16 and
18, alongside root KSK rollover and algorithm-discovery checks. This is a
useful test-design inventory: test invalid and expired zone-key signatures
separately from leaf signatures, and test trust-anchor readiness separately
from algorithm verification. It is not a DNSSEC conformance specification.
The PQ page also explains that an AD bit and successful resolution alone do
not prove algorithm-18 validation. Treat both live web checks as operator
diagnostics, not CI evidence: they query public names and depend on the
browser's configured resolver. Recreate their logic with synthetic isolated
authorities and independently defined expected results.

The [algorithm-discovery page](https://dnstest.dev/dnssec-algorithms/) pairs
one valid and one deliberately invalid zone for algorithms 8, 10, 13, 14,
15, 16 and 18. The invalid case distinguishes an actually verified
signature from an unsupported delegation that merely resolves insecurely.
Its green/yellow/red meanings incorporate IANA implementation/use status; a
missing recommended or optional algorithm is not equivalent to failure on a
required one. This is a useful diagnostic pattern, but it does not prove
negative-proof handling, expiry policy, validation under every route, or
anti-downgrade policy. The site says it uses fresh randomized names for the
browser check while its copyable `dig` examples use fixed names that can be
cached. A project-owned reproduction should use controlled names, independent
authorities, cache-reset or fresh-process controls, and compare the AD bit and
deliberately bogus result together.

The [KSK-2024 check](https://dnstest.dev/ksk-2024/) is a separate trust-anchor
probe based on RFC 8509 sentinels. It pairs a valid DNSSEC control, an invalid
signature control, current-key signaling and new-key signaling. Unsupported
sentinels or ambiguous network outcomes are inconclusive; they do not prove
the new root key is absent. This is useful for resolver trust-anchor
operations, but it says nothing about algorithm-18 or algorithm-19
verification.

The [MTL-ML-DSA-44 draft `-07`](https://www.ietf.org/archive/id/draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07.html)
defines algorithm 19 as more than an alternate algorithm number: DNSKEY
contains an ML-DSA key while RRSIG can carry a condensed Merkle proof and
signed ladder. It defines deduplicated and non-deduplicated response
handling; a client must understand both. Its implementation-status section
lists experimental Verisign LDNS/NSD/Unbound forks backed by the C MTL
reference library. The draft says responses always exceed DNS/UDP size and
recommends TCP for MTL-signed zones.

The [SLH-DSA-MTL draft `-06`](https://www.ietf.org/archive/id/draft-fregly-dnsop-slh-dsa-mtl-dnssec-06.html)
was dated 30 March 2026 and expired 1 October 2026. Its proposed algorithm
numbers and `mtl-mode-full` EDNS option remain `TBD`; its implementation list
is also experimental Verisign forks. Neither draft justifies advertising
algorithm-19 or SLH-DSA support in the Rust product.

FIPS 204 is the primary ML-DSA algorithm specification. The
[Brandefense FIPS 204 guide](https://brandefense.io/pqc/standards/fips-204-ml-dsa/)
is secondary implementation context: it highlights fixed key/signature
sizes, private-key format drift, and hedged signing. The 1,312-byte public
key and 2,420-byte signature sizes should be asserted against current primary
FIPS 204 and DNSSEC drafts before use. They are wire-size constraints, not
evidence that a DNSSEC library can verify the algorithm.

The [Brandefense TLS/PKI guide](https://brandefense.io/pqc/migration/tls-pki-and-certificates/)
and [external crypto inventory guide](https://brandefense.io/pqc/solutions/external-crypto-inventory/)
reinforce separating negotiated key exchange from certificate signature
algorithms. A classical certificate can authenticate a hybrid key exchange;
an ML-DSA certificate alone does not make the session's key exchange
post-quantum. Inventory and observe each TLS hop, including proxy-to-origin
and resolver-to-forwarder connections. The [first-90-days guide](https://brandefense.io/pqc/migration/first-90-days/)
is operational planning advice, not a protocol source: it suggests assigning
ownership, inventorying, piloting hybrid exchange, testing rollback and
budgeting before broad migration.

## Adoption decisions

1. Keep algorithms 18 and 19 independently represented in tests, capability
   reporting and future configuration. Do not infer support for one from the
   other.
2. Keep the DNSSEC signer explicitly unsupported until the algorithm-18
   verifier, key lifecycle, denial proofs, rollover and zone interoperability
   satisfy S10. Algorithm-19 signing and validation require separate work.
3. Keep the 14/15 known-valid and corrupted-signature controls in the
   candidate test matrix. Before advertising PQ capability, replace the
   candidate-only experiment with daemon-route cases for: unsupported-only
   DS 16, 17, 18 and 19; mixed supported and unsupported DS for each; valid
   and invalid algorithm-18 signatures; expired leaf and DNSKEY signatures;
   a valid classical path beside invalid algorithm-18 signatures; and a valid
   algorithm-18 path beside invalid classical signatures. Include a non-PQ
   bogus control, signed denial, checked and CD queries, AD/EDE, peer counts,
   and UDP truncation followed by TCP retry.
4. Preserve ordinary DNSSEC downgrade and unsupported-algorithm behavior as
   the default. Consider an explicit per-view `require-pq-dnssec` policy only
   after a supported PQ algorithm is available, with authenticated DS-based
   activation and tests proving that a failed PQ path cannot fall back to a
   classical path. Keep that policy distinct from TLS hybrid enforcement.
5. Add operational telemetry for configured hybrid policy and the negotiated
   TLS key-exchange group. Distinguish hybrid, classical fallback and failed
   handshakes; do not treat session counts as group evidence. Include DoT,
   DoH, DoQ and DoH3, and avoid logging client identifiers.
6. Require S15 evidence for each supported build: package crypto capability,
   current algorithm vectors, DNSSEC packet-size/TCP behavior, public
   interoperability peers, resource costs, downgrade policy, and a release
   decision. S15 must keep algorithm 18 and 19 claims separate.

S05 case `S05-PQ-DNSSEC-001` tracks current unsupported and mixed-DS behavior.
Q044 remains open until the test matrix runs through the integrated daemon
route and its results are reviewed. This record does not claim PQ DNSSEC
support or slice acceptance.
