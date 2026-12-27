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

The final regression overlay was also compiled against the exact `165b5f26`
baseline. [The failing-run record](before-regression.json) binds its source,
overlay, executable and raw log: three tests passed and the positive,
zero-TTL/order and mixed-case tests failed. The baseline image, source and logs
remain local. An initial missing-trait compilation error is excluded from that
behavioral reproduction.

At `6f3bb89a`, the fresh [ordinary daemon handoff](../denial-handoff/report.json.gz)
ran all 26 questions in both orders across 52 independently rooted daemons.
The DNAME case returned authenticated NOERROR cold and warm, retained the DNAME,
derived unsigned CNAME and independently signed terminal A, and used six cold
peer exchanges and zero warm exchanges. Its live-authority probes left resolver
work unchanged. The full report has 142 resolver replies, 142 authority controls
and 442 peer exchanges. [The preserved pre-fix report](before-handoff.json.gz)
keeps its four differences and 444 exchanges. The new cohort has three
differences and the same eight scope gaps; it adds zero accepted corpus IDs.

The frozen fixture-root daemon SHA-256 is
`4216e1c5800b498820e7508ce0e7ffff4bfb3992096d4e475664e37bf2672ad6`.
Its source-bound build record is embedded in the handoff report. Raw artifacts
remain in `.reference/dname-current-stock` and `.reference/dname-current-handoff`.
The verifier derives the expected target and address from the standards fixture,
checks both client signatures against independent witnesses, requires warm
cache reuse and rejects pre-fix data submitted as a current result.

The six focused signed tests, canonical wire test and 29 handoff/source-scope
Python tests pass. The pinned-original redirection capture is an explicit
evidence gap. Further alias/negative and iterative variants, independent review,
compiled decision coverage and integrated acceptance remain open. No proof
store or aggressive synthesis is enabled.
