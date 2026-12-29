# Post-quantum DNSSEC readiness and adoption

## Current status

Candidate validation covers DNSSEC algorithms 14 (ECDSA P-384), 15 (Ed25519),
18 (ML-DSA-44) and 19 (MTL-ML-DSA-44). Algorithms 16 (Ed448) and 17 (SM2/SM3)
remain unsupported and retain explicit unsupported-algorithm controls. The
locally patched Hickory `0.26.4` packages use RustCrypto `ml-dsa` 0.1.3 for
algorithm 18. The [algorithm-19 candidate](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md)
implements draft-07 verification with bounded, resolver-owned ladder caches
and response-wide ladder selection. Rust deduplicates authenticated ladders in outgoing responses. A downstream MTL-Unbound resolver accepted both denial reads and a standalone A. [Live fork comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#response-local-ladder-deduplication)

The [Rust replay at `0ffdc971`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/DNSSEC-REPLAY-0FFDC971.md) passed the
[42-workload algorithm suite](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-algorithms-0ffdc97.json)
twice. The suite covers algorithms 14–19, valid
and bogus chains, DNSKEY and leaf expiry, signed denial, mixed classical/PQ
signatures and large-answer TCP fallback.

In the [interoperability replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/DNSSEC-REPLAY-0FFDC971.md) at `0ffdc971`, the fixture-root daemon completed [64 encrypted BIND trials](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-bind-ipv6-0ffdc97.json)
and [14 iterative trials](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-bind-iterative-0ffdc97.json).
[PowerDNS Authoritative](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-powerdns-authority-0ffdc97.json)
served online and presigned zones in 18 trials. The [MTL fork replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-mtl-forks-0ffdc97.json)
verified 60 direct and 24 downstream replies. [S05 review](Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff),
authoritative PQ signing and production acceptance remain open.

The [native validation cache](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-b-reuse) now allows opt-in reuse of authenticated positive DS and DNSKEY answers. The [signed reuse regressions](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-resolver/tests/validation_reuse.rs) use Ed25519. Repeat `S05-PQ-DNSSEC-001/002` with reuse off and on, isolating trust anchors and validation policy across views. Check rollover, signature expiry, the [received TTL limits](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/OPERATIONAL-IMPROVEMENTS.md#audit-correction-received-validation-lifetimes) and peer requests. For [Q040](Technitium-Rust-Authority-Checks.md#q040-independent-dnssec-checks), fresh denials authenticated at exact expiration with TTL zero. The [Ed25519 outage replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/stale-ttl-d465cf5e/README.md#exact-signature-expiry) withheld cached denials and stale addresses at equality. Repeat with the advertised PQ algorithms.

The earlier [DNSKEY reuse comparison at `48bbec4`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/S05-DNSKEY-REUSE-48BBEC4.md)
observed fewer peer queries for authenticated denial with the same client
outcomes.

Independent evidence includes VeriSign full/condensed MTL vectors,
OpenSSL/PyCryptodome DNS wire fixtures, the [PowerDNS signature and BIND DS
check](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-EXTERNAL-VECTOR-C6E631A.md), [BIND signed-zone
wire](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-WIRE-D314651.md), a [KSK-anchored route](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-RESOLVER-CANDIDATE.md),
a [signed parent-DS adapter check](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-DS-CHAIN-CANDIDATE.md)
and [seven live BIND parent-DS scenarios](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md).
Each observation remains tied to its recorded source. Those ordinary-policy
routes accept a valid classical leaf signature even when its PQ sibling is
corrupt and a PQ-only parent DS authenticated the DNSKEY set.

The [pinned-original positive comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pinned-pq-positive/README.md)
at `cfbf2998` adds 36 original/stock/observer trials with independently
verified 14, 15, 18, 19 and dual-signature fixtures. Original PQ-only paths
retain Insecure A and Secure DS with no child-DNSKEY query; Rust validates
them. Mixed DS yields original AD clear cold and set warm. This resolves
the positive algorithm-support baseline only; invalid signatures, negative
proofs, named child anchors and rollover comparisons remain separate.

## Optional advertised-PQ policy

The [opt-in policy](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md) adds per-view
`require_pq_dnssec` to native routes. Authenticated DS data advertising
algorithm 18 or 19 with a supported digest, or an explicit PQ trust anchor,
requires a valid PQ DNSKEY and data path. Classical-only delegations retain
ordinary behavior. The policy does not assert PQ protection above the
triggering delegation. Default any-valid validation remains unchanged;
explicit CD permits unchecked data without AD for failed validation.

The [55-scenario policy suite](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-policy-0ffdc97.json)
passed twice at `0ffdc971` across forwarding, conditional forwarding,
iteration, DoT and conditional DoT. It includes ordinary and strict cold/warm
views, CD, hybrid TLS and capped ECS. Both repetitions produced identical typed summaries. The [request-local DS signal reuse](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-DS-SIGNAL-999407E.md) preserved earlier client outcomes and reduced cold peer queries in all 55 scenarios.
The adapter tests cover algorithms 18 and 19 below authenticated DS suffixes
and named PQ anchors, plus parent-side NS/DS validation and classical-only
behavior. An isolated named anchor validates locally. A trusted enclosing
parent keeps the authenticated DS lookup and advertised PQ requirement in
scope. [Named-anchor evidence](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md#isolated-named-trust-anchors)

At `0ffdc971` the [algorithm-19 ZSK replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-mtl-rollover-0ffdc97.json) covered five phases. The [KSK and parent-DS replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-mtl-ksk-0ffdc97.json) checked 144 replies across six publications, including dual DS, cutover, restart during overlap, retirement and recovery.

The [BIND algorithm-18 KSK replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-KSK-CB3C5CC.md) verified overlapping DS records, cutover, retired-signature rejection and recovery after failure backoff through a persistent native TCP daemon. The [hybrid DoT and HTTP/2 DoH follow-up](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-KSK-ENCRYPTED-5FE8C5F.md) verified signed NSEC NXDOMAIN and NODATA through the same rollover, including failure caching and recovery. The [NSEC3 replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-KSK-NSEC3-0EAD5A3.md) verified the same rollover on both transports. The [mixed-view rollover](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-KSK-VIEWS-921E83B.md) verified route attribution and warm reuse in both priming orders.

The [PowerDNS Recursor replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-powerdns-recursor-0ffdc97.json) checked 444 replies across two repetitions, with 148 each from the Recursor, ordinary Rust view and strict Rust view. Two cross-zone runs at `0ffdc971` matched 120 replies in total and reproduced peer counts across ordinary and strict Rust views. Across the earlier [short and long working-directory runs](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RUNTIME-REPLAY-D91AAE8D.md#dnssec-interoperability), typed replies agreed but Recursor startup NS and DNSKEY requests varied. [First run](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-cross-zone-0ffdc97-a.json) · [Repeat](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-cross-zone-0ffdc97-b.json)

Rollover with divergent policy verdicts, cross-zone policy changes, resource qualification, applicable pinned-original comparisons and independent review remain open.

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
is also experimental Verisign forks. Draft publication alone does not establish product support. The local
algorithm-19 candidate has separate functional evidence; SLH-DSA support
remains unavailable.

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
2. Keep authoritative PQ signing in S10 for key lifecycle, denial proofs,
   rollover and zone interoperability. For the existing algorithm-19
   verifier, extend the downstream comparison to cross-key rollover and complete
   resource qualification and review.
3. Retain the valid/bogus 14/15/18 adapter controls and algorithm-18 daemon
   replay with UDP truncation and TCP retry. Cross-check algorithm-18 wire
   data against independent BIND and PowerDNS fixtures. The [PowerDNS signature
   and BIND DS vector check](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-EXTERNAL-VECTOR-C6E631A.md)
   passes; the [BIND authoritative-wire check](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-WIRE-D314651.md)
   verifies independently signed DNSKEY and A RRsets. The [KSK-anchored BIND
   resolver route](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-RESOLVER-CANDIDATE.md),
   [signed parent-DS adapter check](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-DS-CHAIN-CANDIDATE.md),
   and [live parent-DS route](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md)
   pass. Retain expiry and signed-denial controls in the historical
   [26-workload replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md)
   and six mixed classical/PQ and PQ-only DS controls in the
   [32-workload candidate](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-DUAL-CHAIN-63F278F.md).
   The [source-bound rerun at `66f2fb9`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-32-WORKLOAD-66F2FB9.md)
   passed all 32 workloads twice and retained the earlier typed case outcomes
   after the later resolver and cache changes. Keep both records attributed
   to their measured sources.

   Reuse the [pinned BIND build](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#ipv6-encrypted-forwarding-and-pinned-bind-reproduction), add rollover transitions to the [PowerDNS Authoritative served-zone comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-POWERDNS-AUTHORITY.md),
   and review the observed any-valid leaf result independently. Broader
   interoperability and independent advertised-PQ policy review remain open.
4. Keep ordinary DNSSEC behavior as the default. The native resolver now has
   an opt-in per-view `require_pq_dnssec` policy, activated by authenticated
   algorithm-18/19 DS data or an explicit PQ trust anchor. Repeat the
   [five-route policy suite](#optional-advertised-pq-policy) on the changed
   runtime. Combine cross-zone aliases with rollover and divergent policy
   outcomes. Keep DNSSEC policy separate from TLS hybrid enforcement.
5. Add operational telemetry for configured hybrid policy and the negotiated
   TLS key-exchange group. Distinguish hybrid, classical fallback and failed
   handshakes; do not treat session counts as group evidence. Include DoT,
   DoH, DoQ and DoH3, and avoid logging client identifiers.
6. Require S15 evidence for each supported build: package crypto capability,
   current algorithm vectors, DNSSEC packet-size/TCP behavior, public
   interoperability peers, resource costs, downgrade policy, and a release
   decision. S15 must keep algorithm 18 and 19 claims separate.

Q044 covers algorithm validation (`S05-PQ-DNSSEC-001`), advertised-PQ policy
(`S05-PQ-DNSSEC-002`) and [minimized NS negative replies](Technitium-Rust-DNS-Checks.md#s05-minimized-ns-negative-results)
(`S05-NEG-MINIMIZED-001`). With the updated peer, the corrected resolver
passed all 360 reads across algorithms 15, 18 and 19.

Q043 and Q044 share `S05-ECS-001`. The [DO and AD request checks](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/exact-overlap-routes/README.md)
use valid Ed25519 A records. The [IPv6 encrypted denial trials](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/ipv6-encrypted-zero-denial/README.md)
check classical proof visibility and cache state. Keep those results separate
from algorithm-18 and algorithm-19 denial, rollover and policy comparisons.
The [question register](Technitium-Rust-Behaviour-Questions.tsv) tracks the
remaining comparisons and independent S05/S06 review.
