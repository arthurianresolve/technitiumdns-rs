# Post-quantum DNSSEC readiness and adoption

## Current status
Candidate tests cover DNSSEC algorithms 14 through 19. Algorithms 14 (ECDSA
P-384), 15 (Ed25519), and 18 (ML-DSA-44) verify synthetic signed chains and
reject corrupted signatures. Hickory `0.26.4` is patched locally: algorithm 18
is parsed and verified with RustCrypto `ml-dsa` 0.1.3. Algorithm 19
(MTL-ML-DSA-44) now has a [draft-07 verifier candidate](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md)
with independent VeriSign vectors, OpenSSL/PyCryptodome DNS wire checks,
resolver-owned bounded ladder caches and response-wide ladder selection. Its
42-workload daemon suite passed twice at `edd819d`, including ten algorithm-19
chain, lifetime and signed-denial cases. Algorithms 16 (Ed448) and 17 (SM2/SM3)
remain unsupported. This is resolver verification support only; the Rust
DNSSEC signer does not produce ML-DSA keys or signatures.

The [adapter tests](../tools/resolver-spike/src/validation_trials/pq.rs) cover
valid and corrupted 14/15/18/19 chains, plus unsupported-only and mixed DS and
mismatched RRSIG behavior for 16–19 and dual Ed25519/ML-DSA-44 chains. The
[historical integrated route evidence](../evidence/s05/PQ-DNSSEC-INTEGRATED-14-19.md)
predates the patch. The [earlier source-bound replay](../evidence/s05/PQ-DNSSEC-INTEGRATED-18-CANDIDATE.md)
verified valid/bogus algorithm-18 routes, DS controls and large-answer
UDP-to-TCP retry. The [26-workload replay at `fc8a9ac`](../evidence/s05/PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md)
adds DNSKEY/leaf expiry and signed-denial checks and remains historical.
The [historical 32-workload dual-chain replay at `63f278f`](../evidence/s05/PQ-DNSSEC-DUAL-CHAIN-63F278F.md)
extends that scope with six mixed classical/PQ and PQ-only DS workloads.
It preserves both signature algorithms on successful answers and rejects
both invalid leaf signatures or an invalid PQ DNSKEY signature when only
its PQ DS authenticates the child. These are candidate functional results.
The [source-bound 32-workload rerun at `66f2fb9`](../evidence/s05/PQ-DNSSEC-32-WORKLOAD-66F2FB9.md)
passed twice after the later resolver and cache changes. The two typed summaries
are identical, and all case outcomes equal the earlier `63f278f` report. This
refreshes those candidate observations; broader integration, live BIND reruns
and independent acceptance remain separate.

The [external vector check](../evidence/s05/PQ-DNSSEC-EXTERNAL-VECTOR-C6E631A.md)
verifies a PowerDNS draft signature and matches BIND's DNSKEY key tag and DS.
The [BIND authoritative-wire check](../evidence/s05/PQ-DNSSEC-BIND-WIRE-D314651.md)
verifies independently signed DNSKEY and A RRsets. One [BIND-to-Rust KSK-anchored resolver route](../evidence/s05/PQ-DNSSEC-BIND-RESOLVER-CANDIDATE.md) also passes:
the corrected resolver returns an authenticated algorithm-18 A answer after
UDP truncation and TCP retry. A [BIND wire plus signed parent-DS adapter
check](../evidence/s05/PQ-DNSSEC-BIND-DS-CHAIN-CANDIDATE.md) also passes valid
and bogus controls. The [live BIND parent-DS route](../evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md)
passes seven scenarios twice, including mixed signatures and bogus controls.
With a PQ-only parent DS, the validator still accepts a valid Ed25519 A
signature when the PQ A signature is corrupted. This confirms current
any-valid-signature behavior; it does not implement a require-PQ policy.
Pinned BIND provenance, rollover transitions, a PowerDNS served-zone check,
authenticated-DS policy design, original comparison and independent review
remain open before Q044 can close.

## Optional advertised-PQ policy candidate

The [new policy candidate](../evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md)
implements per-view `require_pq_dnssec` for native routes. Authenticated usable
PQ DS data or an explicit PQ trust anchor requires a valid PQ DNSKEY and data
path. Ordinary any-valid behavior remains the default; explicit CD retains
unchecked-data semantics without AD on failed validation. Focused policy,
cache-isolation, independent wire and dual-chain tests pass. Committed-source
daemon replay, mixed-zone transitions, rollover and independent review remain
open. Earlier route records describe the policy that existed at their revisions.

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
2. Keep DNSSEC signing explicitly unsupported until key lifecycle, denial
   proofs, rollover and zone interoperability satisfy S10. Algorithm-19
   signing and validation require separate work.
3. Retain the valid/bogus 14/15/18 adapter controls and algorithm-18 daemon
   replay with UDP truncation and TCP retry. Cross-check algorithm-18 wire
   data against independent BIND and PowerDNS fixtures. The [PowerDNS signature
   and BIND DS vector check](../evidence/s05/PQ-DNSSEC-EXTERNAL-VECTOR-C6E631A.md)
   passes; the [BIND authoritative-wire check](../evidence/s05/PQ-DNSSEC-BIND-WIRE-D314651.md)
   verifies independently signed DNSKEY and A RRsets. The [KSK-anchored BIND
   resolver route](../evidence/s05/PQ-DNSSEC-BIND-RESOLVER-CANDIDATE.md),
   [signed parent-DS adapter check](../evidence/s05/PQ-DNSSEC-BIND-DS-CHAIN-CANDIDATE.md),
   and [live parent-DS route](../evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md)
   pass. Retain expiry and signed-denial controls in the historical
   [26-workload replay](../evidence/s05/PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md)
   and six mixed classical/PQ and PQ-only DS controls in the
   [32-workload candidate](../evidence/s05/PQ-DNSSEC-DUAL-CHAIN-63F278F.md).
   The [source-bound rerun at `66f2fb9`](../evidence/s05/PQ-DNSSEC-32-WORKLOAD-66F2FB9.md)
   passed all 32 workloads twice and retained the earlier typed case outcomes
   after the later resolver and cache changes. Keep both records attributed
   to their measured sources.

   Pin the BIND build, add rollover transitions and a PowerDNS served zone,
   and review the observed any-valid leaf result independently. Broader
   interoperability and a separately designed require-PQ policy remain open.
4. Preserve ordinary DNSSEC downgrade and unsupported-algorithm behavior as
   the default. Review the [explicit per-view `require_pq_dnssec` candidate](../evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md)
   and its authenticated-DS activation separately. Extend daemon, rollover and
   mixed-zone tests before acceptance. Keep this policy distinct from TLS hybrid enforcement.
5. Add operational telemetry for configured hybrid policy and the negotiated
   TLS key-exchange group. Distinguish hybrid, classical fallback and failed
   handshakes; do not treat session counts as group evidence. Include DoT,
   DoH, DoQ and DoH3, and avoid logging client identifiers.
6. Require S15 evidence for each supported build: package crypto capability,
   current algorithm vectors, DNSSEC packet-size/TCP behavior, public
   interoperability peers, resource costs, downgrade policy, and a release
   decision. S15 must keep algorithm 18 and 19 claims separate.

S05 case `S05-PQ-DNSSEC-001` tracks algorithm-18 validation and mixed-DS
behavior, now extended with algorithm-19 verification under the
[MTL candidate record](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md). The [source-bound 32-workload
rerun at `66f2fb9`](../evidence/s05/PQ-DNSSEC-32-WORKLOAD-66F2FB9.md) passed twice,
including the expiry/denial cases, six dual-chain workloads and large-answer
TCP fallback. Its typed case outcomes equal the historical `63f278f` record.
The earlier seven-scenario live parent-DS route records the observed
any-valid-signature behavior. Q044 remains open for broader interoperability,
authenticated-DS policy, rollover transitions, original comparison and
independent review. These scoped observations do not establish production PQ
readiness or integrated slice acceptance.
