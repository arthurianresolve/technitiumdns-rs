# Authenticated DNAME redirection correction

Case: `S05-VALIDATION-002/R8198-DNAME/descendant-redirection`.
Deviation: `S05-DNAME-OWNER-NODATA`, pending independent review.

The focused pre-fix regression at `165b5f26` reproduced a `Bogus` synthesized
CNAME while its signed DNAME and separately signed terminal A were `Secure`.
This explains the SERVFAIL in the earlier
[ordinary daemon handoff](../denial-handoff/README.md). RFC 6672 sections 3.1
and 5.3.4.3 require checking that unsigned CNAME against the signed DNAME,
rather than requiring a CNAME signature.

The candidate uses typed DNAME RDATA with uncompressed wire output and DNSSEC
canonical name handling. Ordinary answer validation defers unsigned CNAMEs
below a response-local DNAME until the DNAME proof is available, preserving
record order. Only an exact suffix substitution with a unique alias and DNAME
target can inherit a determinate DNAME proof. Secure DNAMEs require their
selected explicit-owner signature. Signed CNAMEs retain ordinary verification;
a bogus CNAME signature cannot be repaired using the DNAME. The derived TTL
cannot exceed the received alias or validated DNAME TTL. Authorities and
additionals cannot authorize an answer alias.

The six focused signed regressions in
[`dname_resolution.rs`](../../../crates/tdns-resolver/tests/dname_resolution.rs)
cover the valid positive response, reversed order, TTL zero, mixed-case target,
wrong substitution, exact owner, unsigned DNAME, duplicate aliases, multiple
DNAME targets, oversized substitution, bogus signed CNAME and tampered terminal
data. The wire regression in
[`name.rs`](../../../vendor/hickory-proto/src/rr/rdata/name.rs) checks
uncompressed output, canonical lowercasing and text/binary representation.

The current-daemon cold/warm comparison and live-authority controls are the
next check. The pinned-original redirection capture is an explicit evidence
gap. Further alias/negative and iterative variants, independent review,
compiled decision coverage and integrated acceptance remain open. Earlier
handoff reports keep their observed SERVFAIL; they are not rewritten to claim
the corrected result. No proof store or aggressive synthesis is enabled.
