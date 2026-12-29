# Hickory network DNSSEC patch set

The optional [advertised-PQ policy](../../evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md)
requires a PQ path after authenticated usable PQ DS data or an explicit PQ
trust anchor. It separates policy cache keys and retains ordinary any-valid
behavior by default. Configuration is passed through the vendored resolver;
the wire and cryptographic algorithms remain unchanged by this policy.

Base: Hickory DNS `hickory-net` 0.26.4, upstream commit
[`12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa`](https://github.com/hickory-dns/hickory-dns/tree/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa)
(`v0.26.4`). The workspace and standalone resolver probe patch crates.io to
this source directory. Upstream MIT/Apache-2.0 licences are retained.

The local change in `src/dnssec/mod.rs` limits the DNSKEY RRset fallback to
keys authenticated directly by configured trust anchors. A DNSKEY matching an
authenticated DS is a candidate for verifying its RRset's RRSIG; it does not
make an expired, corrupted or missing DNSKEY RRSIG secure. The old fallback
checked the post-DS proof state and could accept such a DNSKEY RRset when all
its keys matched DS records. The regression is the isolated daemon replay
`S05-PQ-DNSSEC-001` in
`crates/tdnsd/tests/resolver_ecs_validation.rs`, using the project-owned
validation peer in `tools/resolver-spike/src/validation_trials/reference_peer.rs`.

A second correction skips parent DS lookup when a DNSKEY in a non-root RRset
matches a configured named trust anchor. The anchored key must still verify
the DNSKEY RRset's RRSIG before its unanchored ZSK can sign data. A zone with
no matching anchor retains the signed parent-DS path. The focused red/green,
invalid-signature and parent-DS controls are in `src/dnssec/handle_tests.rs`;
the [BIND resolver-route candidate](../../evidence/s05/PQ-DNSSEC-BIND-RESOLVER-CANDIDATE.md)
records algorithm-18 interoperability and UDP-to-TCP retry. The small local
`test-support` crate with a `critical-section` std implementation restores
standalone vendored unit tests; neither is a daemon runtime dependency.

The standalone manifest also selects the repository's patched
`hickory-proto`, so [the signed-parent-DS BIND fixture test](../../evidence/s05/PQ-DNSSEC-BIND-DS-CHAIN-CANDIDATE.md)
checks algorithm 18 against the same implementation as the workspace.

This changes DNSSEC validation for all algorithms, not only ML-DSA-44. Keep
the patch until the same behavior is fixed and verified in a pinned upstream
release. See RFC 4035 section 5.3.1 for DNSKEY authentication and RRSIG
validity requirements.

The strict advertised-PQ policy checks parent-side DS data when an enclosing
trust anchor can authenticate it. At a named anchor with no trusted ancestor,
it validates from the local key. Before this correction, a valid signed lookup
under an isolated named anchor failed when the peer had no parent DS response.
The resolver-spike dual-chain regression also configures a trusted parent and
a classical child anchor together. In that case strict validation still
queries DS and rejects a bad advertised PQ leaf signature for algorithms
18 and 19. [Policy evidence](../../evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md#isolated-named-trust-anchors)

The algorithm-19 increment adds a per-validator `MtlLadderCache` and gathers
signed ladders across response sections before RRset validation. An
independently generated deduplicated response reproduced a false Bogus result
at `cf26740`; the corrected signed-parent-DS regression passes. Verified
condensed signatures regain their full ladder for downstream caching. Cache
keys include relevant response ladders so a missing-ladder failure does not
mask a later complete response. These changes do not bypass DNSKEY trust or
RRSIG time checks. See [the MTL candidate](../../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md)
for test provenance and remaining gates.

For a bundled signed CNAME and terminal denial, the DNSSEC handle checks the
NSEC or NSEC3 against the last target of the authenticated explicit alias
chain (RFC 2308 §2.1). Each CNAME must already be secure, the chain must be
unambiguous and bounded, and the SOA must be secure. Wildcard expansion and
DS/DNSKEY lookups retain their existing proof paths. The PowerDNS Recursor
comparison exercises the public daemon path for algorithm-18 NSEC responses.

The strict advertised-PQ validator reuses authenticated positive DS
classification from DNSKEY validation within a single validation request.
The bounded table keeps the signer name, policy signal and validity window.
It admits an exact signed DS answer and checks the monotonic TTL and RRSIG
times before reuse. A later client request still checks its delegation.
The focused regression counts DS queries on distinct A and AAAA lookups.
The lifetime controls cover zero TTL, truncated and insecure responses.

## S05 bounded authenticated DS/DNSKEY reuse

Adds an opt-in route-scoped positive authenticated cache. Immutable anchor
identity, validation policy, TTL, absolute signature windows and entry/byte
budgets gate reuse. It excludes unchecked, negative, alias and failed data.
Native configuration and signed/UDP regressions are linked in
`evidence/s05/OPERATIONAL-IMPROVEMENTS.md`. Independent compatibility review
remains pending. This does not enable RFC 8198 synthesis.

### S05-VALIDATION-TTL-CAP

The validation key excludes wire TTLs. Apply the shortest data and selected
signature lifetime before storing a verdict and again on reuse. A positive
cache minimum cannot extend that bound. Skip zero-lifetime signed verdicts
and recheck the selected signature's wall-clock window on cache hits.
The [signed reuse tests](../../crates/tdns-resolver/tests/validation_reuse.rs)
vary both initial and later TTLs and count parent lookups.

## S05-DNAME-REDIRECTION

The ordinary answer validator authenticates an unsigned synthesized CNAME only
after verifying its response-local DNAME, checking the exact descendant suffix
substitution and requiring a unique alias and DNAME target. Explicitly signed
CNAMEs keep ordinary signature verification. Derived TTLs are bounded by the
received alias and validated DNAME lifetimes. DNAME records in authorities or
additionals cannot authorize an answer alias. The source-order-independent
deferral avoids querying DS/NS for an alias whose proof comes from the DNAME.

Case: `S05-VALIDATION-002/R8198-DNAME/descendant-redirection`. Regressions are in
`crates/tdns-resolver/tests/dname_resolution.rs`. This correction does not enable
aggressive synthesis or supply independent review or measured decision coverage.

## Cache ownership reporting

The [Q046 observer](../../evidence/material-improvements/Q046-NATIVE-SOCKETS.md)
reads RRset validation occupancy with a nonblocking lock and forwards MTL
ladder samples. Configured limits are available even if a lock is busy.


## HTTPS origin authority

For `S05-FORWARD-003` / Q033, the shared HTTP request context stores a parsed
origin authority separately from the TLS host identity. A non-default HTTPS
port is retained and IPv6 literals are bracketed. TLS name verification and
SNI continue to receive the host alone. The authority is parsed once per
connection instead of on every query. Both HTTP/2 and HTTP/3 builders use the
same constructor. The live TLS 1.2/1.3 regression is in
`crates/tdns-resolver/tests/doh_authority.rs`; shared default/non-default and
IPv6 URI controls are in `src/http.rs`. Compiler-attributed decision coverage
and independent disposition remain separate from functional results.


## Response-phase retry eligibility

`NetError::H2Body` continues to classify connection health and transport metrics
as before. The separate `can_retry_on_reused_connection` predicate excludes
HTTP/2 body failures from transparent stale-session repair: response headers
already arrived, so the caller's lookup retry/fallback policy owns any resend.
The resolver still invalidates the failed connection. Reused pre-body failures
retain their bounded one-shot repair. `S05-FORWARD-003` tracks live FIN replay
and the distinct-header/body policy controls; no additional MC/DC credit is
claimed without compiler attribution and independent review.
