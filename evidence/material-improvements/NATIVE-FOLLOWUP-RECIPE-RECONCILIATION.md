# Reconcile native follow-up recipes with implemented behavior

Two failures from [run `52471061908`](NATIVE-SOURCE-13737268.md) came from
recipes that predate implemented behavior. Frozen original observations
remain unchanged. Both replacements require new capture before current
qualification; no earlier raw run is relabeled with new source hashes.

## Accepted zero-cap route

`capture_native_ecs_zero_boundaries.sh` already delegates to the canonical
zero-cap capture. The broad refresh driver incorrectly bypassed that wrapper
and directly ran the retired collector, whose assertion requires rejection
before readiness. The driver now selects `replay_native_ecs_cap_zero.py`.
Explicit 0NET remains covered by the native cache-state matrix; the canonical
zero-cap schedule checks no-client-ECS and explicit-ECS cold and warm replies
against the separate frozen original captures.

At `82828586918f69771f00960b0fc94e083843dbfc`, two canonical captures in
distinct network namespaces used four fresh processes. All seven report
controls and two independence controls passed. The local normalized pair
is retained under `.reference/cap-zero-driver-replacement/`. The startup
failure and its five-second harness kill remain documented in the
[legacy mismatch record](ZERO-CAP-READINESS-5E86237F.md). The pending
`S05-NATIVE-ECS-CAP0` difference and cold client-echo review are unchanged.

## Response-local authenticated DNSKEY reuse

Commit `881e73b1e73a1f95d4bf2942db832c7f832ccaf2` introduced the response-local
key table and regressions in `vendor/hickory-net/src/dnssec/handle_tests.rs`.
SOA and NSEC RRsets may reuse one authenticated child DNSKEY response while
its key TTL and proving signature remain live. Zero TTL, unauthenticated
keys and unusable signatures cannot supply reuse. The archived signed-negative
candidate predates this implementation and fetched the child key twice.

The checker now selects its work profile by the candidate's ancestry of
that implementation commit. The profile is explicit in new normalized
reports. The fixture's independently specified graph requires the terminal
A query, four key owners and three delegation edges. Invalid denials also
require their parent-DS and minimized-NS fallback work. Every query multiset
must match; removing a root-key fetch cannot be hidden by duplicating a DS
query. The historical profile retains its second child-key lookup and all
eight archived reports continue to validate unchanged.

The original ordinary reply oracle, false-proof checked/CD assertions,
DNSSEC flags, ECS absence, source address, listener, process independence
and sequence comparison are unchanged. The profile is a candidate work
contract; original peer work remains a separate reported field. It does not
claim original query-count parity or a performance result.

New capture provenance binds the complete committed Rust and vendor trees
and explicitly inventories the response-reuse implementation and regression
source. Fresh reports require that snapshot; an old report cannot opt into
the new profile. Two new mutation controls reject duplicate child-key work
and a missing root-key fetch. New reports are versioned by source commit,
preserving the immutable `resolver-negative-daemon-candidate-dot.json`
archive and its existing evidence pins.

Nine checker regressions pass, including all eight historical reports,
profile substitution, missing full-runtime evidence and same-count trust
chain mutations. The locked offline Rust 1.99.1 workspace
`validation_reuse` binary passed all ten tests. The vendored private tests
were source-audited; Cargo refuses to test that excluded dependency through
the root workspace, so those two private tests were not counted as executed.
No production Rust, lockfile, compiler default or reference fixture changed.

Fresh signed capture and its ten rejection controls remain required.
`S05-DNSKEY-REUSE`, Q040, independent review, MC/DC and S05/S06 acceptance
remain open. The [observed before-run work delta](SIGNED-NEGATIVE-PEER-WORK-5E86237F.md)
is retained separately from the source-derived contract.
