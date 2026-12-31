# RFC 8198 independent DNSSEC review dossier

Designated reviewer: **George Dietrichsbruckner (MacArthur)**, supplied by the
user. Review findings, reviewed revision and decision have not been received.

Status: review requested; no independent approval and no aggressive synthesis
implemented or enabled. The requested implementation order explicitly requires
independent DNSSEC review first. S05-D does not borrow acceptance from S05-B's
positive DS/DNSKEY cache or from existing negative-answer caching.

The separate [independent audit](RFC8198-INDEPENDENT-AUDIT.md) is a static
review of candidate `07365661`. The [implementation correction record](RFC8198-IMPLEMENTATION-CORRECTIONS.md)
tracks the ordinary validation fixes and their candidate checks. The
[97-case corpus](RFC8198-REVIEW-CORPUS.json) preserves the initial mapping
of 40 IDs to 53 signed library configurations. The [ordinary daemon replay](denial-corpus-608c18b5/README.md)
exercised 59 IDs, including those 40, in 77 profiles per pass. It records
the direct RRSIG refusal and two timeout profiles separately. The [corrected daemon and paired lifetime checks](denial-corpus-647fc959/README.md)
repeated the 59 and added six distinct cases. The [expiry and NSEC3 replay](denial-corpus-8564f04e/README.md)
added six more, bringing ordinary daemon coverage to 71 of 97 IDs. The
The remaining 26 IDs have a source-qualified handoff captured at
[`a270ccb1`](denial-handoff/a270ccb1-report.json.gz), with 52 fresh processes
and 142 interleaved local-authority replies. Its two schedule orders also
repeat 14 iteration-boundary controls. The handoff covers the previously
library-only child-apex and mixed parent/child DS-cut denials through the daemon
and live local authority. Three corpus differences and seven scope gaps remain.
The [pinned-original comparison](denial-handoff/DS-CUT-ORIGINAL-COMPARISON.md)
records both DS-cut cases: RCODE and AD agree, while EDE and cold upstream
exchange counts differ. The replay at
`a270ccb18d41ae61cf79cd26b25d8a5736e419cb` repeats the pinned DS-cut outcomes.
Its runtime fingerprint matched `dev` at capture-time commit
`c0b4cef296d4ba9431d741958964502dee7b32b6`. Since then, 25 runtime input paths
have changed, so current-source Q040 replay and independent review remain open.
No new corpus IDs were accepted and aggressive synthesis remains disabled.
The [reference replay](signed-original-1618ca97/README.md) separates early and late reads in the expiration second. It covers
the same 77 ordinary profiles in both orders. Review the 48 cold AD
replies with EDE 12 separately from the subsequent SERVFAIL replies.
All ten direct RRSIG requests were refused before any upstream work.
The [co-hosted replay](signed-original-1618ca97/integrated.json.gz)
confirmed the 192 Rust denial lifetime results with reporting off.

In the [signed outage replay](stale-ttl-1618ca97/signed.json.gz),
previously cached NSEC and NSEC3 denials became unusable at the exact
signature expiration second. This extends an existing ordinary cache case.
It gives no credit for proof reuse across questions.

Scope: RFC 8198 NSEC and NSEC3 denial-proof reuse for S05-VALIDATION-002 / Q040.
Review against [RFC 8198](https://www.rfc-editor.org/rfc/rfc8198), RFC 4035,
RFC 5155, RFC 6840, RFC 8020 and RFC 9276. These references identify the required
standards review; this dossier does not claim that a reviewer has performed it.

## Proposed admission and ownership

Use a separate proof store with explicit entry and byte limits, a per-zone
proof limit and a bounded per-query synthesis budget. It is owned by one
immutable client view, route, trust-anchor generation and DNSSEC policy.
Reconfiguration starts a new store. Live locally published delegations must
also bind their authority generation; exclude them until this is implemented.
Never share proofs with CD bypass or across views, validation modes, forwarding
exceptions or ECS-dependent answer partitions.

Admit only after local validation of a complete, correlated answer. Each SOA,
NSEC/NSEC3 and selected covering RRSIG must be authenticated and current.
Retain signer/zone identity and the precise proof role; an AD bit supplied by a
peer is insufficient. Reject truncated, malformed, contradictory, diagnostic,
bogus, insecure, unchecked or unrelated records. A successful response alone
is not an admission criterion. Pending work and failures are not proofs.

Budget parsed objects, names, signatures, indexes and wire reservations. Charge
before publication, evict atomically and remove associated index entries.
Expiry cleanup must be bounded and must not consume foreground worker seats.
Do not combine generations or extend a lifetime by rereading or persisting it.

## Proposed synthesis rules

1. Recheck view, route, policy and trust generation, zone ownership, class,
   proof TTL and every selected signature's inception/expiration on each use.
   Enforce monotonic age and current wall-clock validity. Set synthesized TTL
   to the minimum remaining proof, SOA negative-cache and signature lifetime.
2. For NSEC NODATA, require an exact owner and exclusion of both requested type
   and CNAME. Preserve empty non-terminal semantics. A parent-side delegation
   NSEC only proves DS absence at that cut; child-side apex data cannot deny DS.
3. For NXDOMAIN, prove both the queried next-closer name's absence and wildcard
   absence at the closest existing encloser. Use canonical DNS name ordering,
   with wrap-around, apex, escaped labels and case handled correctly. Reject
   unsupported zone cuts and contradictory existence evidence.
4. For NSEC3, require the same authenticated zone, algorithm, iterations and
   salt for all combined proofs. Apply bounded hashing and the reviewed NSEC3
   iteration policy. Establish closest-encloser, next-closer and wildcard roles
   explicitly. Initially exclude every opt-out proof from aggressive synthesis;
   expanding that scope requires a separate reviewed rule and corpus.
5. Do not invent CNAME/DNAME chains, wildcard positive answers, DS transitions
   or descendant cuts. Keep the existing resolver as the fallback for every
   unsupported or incomplete proof. Negative-answer caching and RFC 8198
   interval synthesis remain distinct operations.
6. Publish only a complete synthesized answer. Preserve DO/CD/AD and EDE rules;
   return the necessary proofs to DO clients. Coalescing and upstream fallback
   retain existing waiter, worker, cancellation and signature-expiry guarantees.

## Required independent corpus and failure controls

Freeze inputs and expected results independently of Rust output. Cover both
NSEC and NSEC3 with exact NODATA, NXDOMAIN, empty non-terminals, closest-encloser
and wildcard roles, canonical wrap, unrelated zone, delegation boundaries,
CNAME/DNAME, opt-out, unsupported algorithms, iteration limits and mixed
parameters. Include good signatures alongside invalid, expired, not-yet-valid,
wrong-key, changed-DS, rollover and changed-trust generations. Vary view, ECS,
CD, DO, routes and authority publication independently.

For each candidate, pair a cold ordinary resolution with a covered-name query.
Compare the client response, AD/DO/CD, TTLs and returned proofs, actual peer
work, cache admission/eviction and the precise proof roles selected. Include
positive controls proving the peer observer works, and mutation controls for
one interval endpoint, bitmap bit, proof owner, signature boundary and namespace.
Retain failures and unsupported sites; synthetic truth tables confer no MC/DC.

## Review disposition to supply

Record reviewer identity and independence from implementation, exact reviewed
revision, standards/rule-by-rule findings, corpus identity, unresolved issues,
approved scope and explicit decision. Review must decide the opt-out exclusion,
NSEC3 work limits, zone-cut handling, proof combination rules and trust-generation
invalidation. Record a separate implementation/candidate comparison review and
slice acceptance; a design approval alone is not S05 acceptance.

## Remaining scope gaps

The [ordinary handoff](denial-handoff/README.md) checks static contexts and
the response cache. Seven Q040 cases still lack the following observations.

| Case suffix | Evidence needed to close the gap |
|---|---|
| `different-view-or-route` | Replace a recursive route in place and show which generation answers a warm question. |
| `changed-trust-or-policy` | Change trust within one context and show that old validation cannot authorize a new answer. |
| `entry-or-byte-or-zone-limit` | Reach each proof-store budget independently and measure admission and per-zone charges. |
| `query-work-limit` | Exhaust synthesis scan and hash budgets independently and observe bounded fallback. |
| `eviction-and-expiry` | Show proof and index removal on eviction and expiry. |
| `partial-admission` | Reject part of a proof set and verify atomic rollback of entries, indexes and charges. |
| `cleanup-and-foreground` | Hold cleanup work while measuring foreground progress and resource release. |

The daemon can reload local authority data. It has no equivalent live
recursive route or trust replacement for the first two controls. The last
five require a proof store. Independent DNSSEC review must precede that
implementation. Keep ordinary cache measurements separate from synthesis.
