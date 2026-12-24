# Independent RFC 8198 implementation-readiness audit

Addressed to **George Dietrichsbruckner (MacArthur)**, the reviewer designated by the user.

**Recommendation: no-go for enabling or integrating aggressive NSEC/NSEC3 synthesis.**
The design dossier is a useful starting contract, but the existing denial validator
has correctness issues requiring disposition, and no authenticated proof store,
synthesis implementation or independently frozen RFC 8198 corpus exists in the
reviewed revision. Continue design refinement and corpus preparation; obtain the
designated review before the requested implementation/integration step. This
model-generated static audit is input to George's review, not George's independent
approval, a completed compatibility review, MC/DC acceptance or S05 acceptance.

## Binding, method and limits

- Reviewed runtime, tests, plan and dossier: immutable commit
  `07365661577c5bd84ca4efc12bad8fc5a346aaa8` (`07365661`). All source locations
  below refer to that commit, regardless of subsequent checkout changes.
- Model metadata: **GPT-6.1 Sol, extra-high reasoning**. Findings are static;
  George's independent review and decision remain pending.
- Working location: the task checkout. Observed HEAD
  at review start: `feefd275f5bef76a8987b9c42f4bbfa2a08605cc`.
  The ongoing adaptive-forwarding changes in `health.rs`, `health/adaptive.rs`,
  `lib.rs`, `main.rs` and `dns.rs` are outside this audit.
- Read `AGENTS.md`, the repository migration skill and its evidence/slice rules,
  the architecture's S05 decision and handoff, Q040/Q043/Q044, decision-coverage
  rules, the RFC 8198 dossier and the S05-B implementation ledger. Inspected
  native reply/backend/pool/configuration boundaries, vendored Hickory denial
  verification and positive authenticated-cache code, and the relevant tests.
- **Tests actually run: none.** No build, reference capture, replay, benchmark,
  vulnerability reproduction, attack case or Git mutation was performed. Commands
  were read-only source/status inspection and retrieval of public RFC text.
  Only this new report was written. Existing reported test passes were read as
  historical evidence, not rerun or independently endorsed.
- Findings describe static control/data flow. Wire-level reachability and exact
  daemon output require the proposed functional regressions. Severity is review
  priority and potential correctness impact, not an experimentally calibrated
  vulnerability severity.
- The primary implementer reported that a correction for finding F3 is being
  prepared. That prospective candidate was not reviewed or verified here. Keep
  F3 open against this pin until its exact replacement revision and confirming
  evidence receive review.

The required platform remains Rust edition 2024/MSRV 1.99.1 with locked ordinary
verification and unchanged host default toolchain. Optional MC/DC instrumentation
must remain separate. No runtime or toolchain compliance claim is made by this
read-only audit.

## What exists at the pin

| Mechanism | Actual scope | RFC 8198 credit |
| --- | --- | --- |
| Native negative-answer validation and caching | Hickory checks the denial in the received answer; `Answer` retains a complete answer under the native question/route/generation/CD/ECS key. It computes a negative SOA limit and checks signature time again when serving. | Existing-answer reuse only; no interval search for a different question. |
| S05-B authenticated cache | Opt-in positive DS/DNSKEY answers, at most 256 entries/4 MiB per configured route. Separate routes/views have separate stores; one route's ECS variants share its positive validation store. CD clients do not attach it. Live child-authority bindings are excluded. | Positive validation-work reuse only; admission explicitly excludes empty/negative answers and aliases. |
| RFC 8198 proof reuse | Dossier and proposed rules only. No zone-indexed proof store, selected-proof result or new-name synthesis path was found. | **Unimplemented and disabled.** |

Key pinned locations: `crates/tdns-resolver/src/native.rs:24`, `reply.rs:259`,
`reply.rs:331`, `pool.rs:41`, `pool.rs:52`,
`vendor/hickory-net/src/dnssec/authenticated_cache.rs:21`, `:77`, `:103`, `:165`,
`crates/tdns-resolver/src/backend.rs:493`, `:533`, `:738`,
`crates/tdns-resolver/src/backend/child.rs:113`, and
`evidence/s05/OPERATIONAL-IMPROVEMENTS.md:129`.

Useful existing protections should be retained: secure-only denial RR collection;
foreign-class rejection; NSEC/NSEC3 wildcard-label checks; NSEC3 signer equal to
the hashed owner's zone; NSEC exact NODATA checks for QTYPE/CNAME; rejection of
NXDOMAIN at proven NSEC empty non-terminals; parent/child DS separation;
canonical-order tests; bounded positive-cache reservations; positive-cache
anchor-object/policy compatibility; and monotonic plus wall-clock checks.
These are individual protections, not evidence that arbitrary proof combinations
are safe.

## Findings requiring disposition

### F1 — High: NSEC3 opt-out dependence is erased before AD is decided

**Classification:** existing response-validation correctness issue and a blocker
to treating the current `Secure` result as reusable denial evidence.

`vendor/hickory-net/src/dnssec/nsec3.rs:257` obtains closest-encloser,
next-closer and wildcard roles. At `:284` the presence of all three produces
`Proof::Secure`; the selected next-closer record's opt-out flag is not examined.
The wildcard-answer branch at `:479` similarly returns Secure for a covering
next-closer record without examining opt-out. The wildcard-NODATA branch at
`:502` also discards that property. `find_covering_record` at `:732` does not
filter opt-out. The DS opt-out paths at `:433` and `:445` also return Secure.

The parent `verify_response` at
`vendor/hickory-net/src/dnssec/mod.rs:443` treats a secure scalar denial verdict
as success without propagating opt-out dependence to the returned RRsets.
`crates/tdns-resolver/src/reply.rs:304` and `:322` derive answer security from
secure RRset markings and signed-proof presence; `:571` then uses that answer
security to set AD. There is no final NSEC3 opt-out check in this path.

[RFC 5155 §9.2](https://www.rfc-editor.org/rfc/rfc5155#section-9.2) says AD
**MUST NOT** be set when a returned closest-(provable)-encloser proof depends on
an opt-out next-closer record. A valid signature over an opt-out interval does
not authenticate the nonexistence of every covered insecure delegation.
[RFC 8198 §5.2](https://www.rfc-editor.org/rfc/rfc8198#section-5.2) separately
forbids using a covering opt-out NSEC3 to synthesize that name's nonexistence.

**Required change:** preserve `opt_out_dependency` with the selected proof
roles; suppress AD when §9.2 applies while preserving ordinary resolver semantics
for legitimate insecure delegations. Do not blanket-convert every such ordinary
response into bogus. For the initial aggressive cache, reject every opt-out
proof as the dossier already proposes. Exact-owner versus covering proof use
must remain explicit. Do not equate cryptographically Secure NSEC3 RRsets with
a Secure negative conclusion.

**Confirming regression:** independently signed ordinary NXDOMAIN,
wildcard-NODATA, wildcard-positive and DS-denial families with the same complete
role structure, varying only the selected next-closer opt-out property. Expected
AD follows §9.2; aggressive admission remains absent for opt-out. Record both
the validator result and native client flags, including DO/CD combinations.

### F2 — High: direct covering opt-out shortcuts omit the closest-provable-encloser obligation

**Classification:** existing DS-denial semantic-completeness issue; distinct from
F1's AD issue. No exploit was constructed or run.

`vendor/hickory-net/src/dnssec/nsec3.rs:433` accepts an unmatched DS question
when its own hash is covered by an opt-out record, before requiring a
closest-provable-encloser proof. `verify_nsec3_insecure_delegation` at `:227`
has the equivalent direct-cover shortcut. The latter is consumed by
`vendor/hickory-net/src/dnssec/mod.rs:1116` to classify a delegation as insecure.
The later next-closer path at `nsec3.rs:445` does require the closest-encloser
machinery; that does not repair the earlier return.

[RFC 5155 §8.6](https://www.rfc-editor.org/rfc/rfc5155#section-8.6) requires a
closest provable encloser proof plus an opt-out next-closer covering record when
there is no matching NSEC3 for a DS question. Section
[8.9](https://www.rfc-editor.org/rfc/rfc5155#section-8.9) requires the analogous
proof for referrals. A single proof can perform several roles, but those roles
must all be established; a covering hash interval alone is not that proof.

**Required change:** use one checked proof-combination result for unmatched DS
and insecure-delegation recognition. Require the authenticated proper parent,
matching closest provable encloser and covering next closer before making the
insecure-delegation conclusion. Preserve legitimate exact-match NS/no-DS
delegation handling and the existing next-closer empty-non-terminal cases.

**Confirming regression:** complete proof, missing closest-encloser role,
missing next-closer role, wrong parent, and one-record/multiple-valid-role
controls, with the expected semantic result independently specified. Existing
`nsec3_ds_no_data_opt_out_next_closer` at `nsec3.rs:1684` removes a record in
one next-closer fixture; it does not demonstrate that the separate direct-cover
shortcut requires a complete proof.

### F3 — High: DS reuse can enlarge the received authentication lifetime

**Classification:** existing validation-cache issue materially inherited by the
new S05-B positive authenticated cache. Candidate correction requires separate
verification; it is not certified by this report.

There are two related paths:

1. `vendor/hickory-proto/src/dnssec/rdata/rrsig.rs:78` calculates an
   authenticated TTL from RRset TTL, Original TTL and expiration, but cannot
   include the received RRSIG record's TTL. The generic verifier calls it at
   `vendor/hickory-net/src/dnssec/mod.rs:1955`. The output code at `:677`
   clamps to freshly received data and selected-signature TTLs **only for
   DNSKEY**. For DS, `:691` and `:700` can overwrite both DS and its selected
   RRSIG with the longer adjusted TTL, losing the originally shorter signature
   TTL, including zero.
2. `RrsetVerificationContext::key` at `mod.rs:2288` deliberately excludes TTLs.
   `Record` equality at `vendor/hickory-proto/src/rr/record.rs:430` also
   excludes them. `ValidationCache::get` at `mod.rs:2148` returns the original
   adjusted TTL without aging it. A same-content DS response with a shorter
   fresh TTL can therefore hit an older validation verdict and receive that
   older TTL, because the DNSKEY-only clamp does not apply to DS.

`AuthenticatedCache::entry` then sees the overwritten DS/signature TTLs at
`vendor/hickory-net/src/dnssec/authenticated_cache.rs:175`, `:185` and `:200`,
and establishes a new monotonic retention window from the current lookup's
start at `:226`. Its otherwise good wall-clock checks do not recover a lost
received-wire TTL. The path matters when a normal validation verdict survives
an authenticated-answer cache miss/eviction or when the received signature TTL
is already the limiting value on first admission.

[RFC 4035 §5.3.3](https://www.rfc-editor.org/rfc/rfc4035#section-5.3.3)
requires the authenticated TTL to be no greater than **all four** limits:
received RRset TTL, received RRSIG TTL, Original TTL and remaining signature
validity. Cached validation success must not enlarge the fresh response's
limits. This can retain delegation evidence beyond the peer's declared
lifetime even though the signature's absolute validity has not yet ended.

**Required change:** apply the fresh data/selected-signature/original-TTL/current
validity minimum to every secure RRset before replacing TTLs, including DS and
denial/SOA RRsets. Preserve original received bounds until that calculation.
Cap reused validation verdicts by their remaining monotonic lifetime and recheck
selected-signature wall time. Do not solve this by trusting previously rewritten
TTLs at the later authenticated-cache boundary.

**Confirming regression:** prime a valid same-content validation verdict, cause
an ordinary authenticated-cache miss, then supply a correlated DS reply with a
shorter or zero data TTL and independently shorter or zero selected-RRSIG TTL.
Assert the fresh result's TTL, admission/charge and subsequent peer work. Include
first-admission signature-TTL controls, expired and future-inception wall times,
and non-DNSKEY denial/SOA paths. Existing `validation_reuse.rs:193`, `:237`
and `:366` cover useful zero-budget/expiry cases, but do not cover a warm
verdict followed by shortened same-content DS wire lifetimes.

### F4 — Medium: DNAME's descendant restriction is incorrectly applied at its own owner

**Classification:** existing interoperability/correctness issue, generally a
false rejection rather than an unsafe synthesized answer.

`vendor/hickory-proto/src/dnssec/rdata/nsec.rs:150` and
`rdata/nsec3.rs:338` fold a DNAME bitmap into `is_ancestor_delegation`.
`vendor/hickory-net/src/dnssec/mod.rs:2507` and `dnssec/nsec3.rs:363` then
reject exact-owner NODATA for every non-DS type using that combined predicate.
A DNAME at an ordinary authoritative owner does not make that owner a
parent-side delegation. For an absent type such as A at the DNAME owner,
ordinary exact-owner NODATA can be valid. A query below that owner has different
semantics and must not be denied from that DNAME-bearing proof.

[RFC 6840 §4.1](https://www.rfc-editor.org/rfc/rfc6840#section-4.1) distinguishes
ancestor delegations from DNAME and restricts a DNAME proof's use for
**subdomains**, not all other types at the DNAME owner. RFC 5155 §8.3 separately
forbids using a DNAME-bearing closest-encloser match for descendants.

**Required change:** split true parent-side delegation classification from
the predicate that prevents descendant denial. Use signer/zone provenance when
classifying an ancestor delegation. Keep the existing descendant and closest-
encloser prohibitions, but allow independently authenticated exact-owner NODATA
when its type bitmap and response semantics permit it.

**Confirming regression:** independently specified NSEC and NSEC3 cases for
the DNAME owner with an absent ordinary type, DNAME itself, CNAME presence,
and a child name. Pair these with a real parent-side delegation at the same
shape of owner name so the two restrictions cannot collapse again.

### F5 — High readiness blocker: existing verdicts cannot be the proof-cache admission API

**Classification:** design/integration prerequisite. The absence of an RFC 8198
implementation is not itself a discovered runtime vulnerability.

`vendor/hickory-net/src/dnssec/mod.rs:395` and `:410` project secure records
to `(name, RDATA)` tuples. `verify_nsec` at `:2467` and `verify_nsec3` at
`dnssec/nsec3.rs:108` return only a scalar `Proof`. This loses the selected
RRSIG, authenticated signer, policy/anchor provenance and exact roles used.
NSEC takes a secure SOA owner as a possible boundary at `mod.rs:2483` but
does not receive per-record signer identities. NSEC3 checks parameter equality
at `nsec3.rs:544`; same parameters alone do not establish the same zone and
trust context. With an SOA present, `:848` does enforce the zone name, which
must be retained rather than inferred again later.

The final `signed_negative_proof` at
`crates/tdns-resolver/src/reply.rs:116` is a shape/signature-presence check;
its comment at `:138` correctly delegates full semantics to Hickory. It must
not be promoted to independent proof validation or used to admit raw trace
records from `backend/diagnostics.rs`. The diagnostic collector explicitly
observes responses before the local validation result.

**Required change:** introduce a non-public, validator-created checked proof
object carrying the authenticated zone/class, selected signed RRsets and their
received bounds, signer identity, denial kind, exact/covering role, closest
encloser, next closer, wildcard role, NSEC3 parameters and opt-out dependence.
Attach immutable route/view/policy/trust/authority-generation and ECS eligibility
at the native boundary. Only complete locally validated responses may produce
this object. An upstream AD bit, success, a standalone signed RRset, or a
diagnostic projection must never construct it. Re-run the proof combination
for each newly queried name; the roles for the priming question are not proof
of a second question.

This is the concrete implementation boundary needed to satisfy dossier
`RFC8198-REVIEW.md:26` and `:40`, RFC 4035 §5.4 and RFC 8198 §5. An independent
multi-zone/multi-signer corpus must confirm that a combination is refused even
when every component RRset individually authenticates.

### F6 — Medium readiness blocker: parsed NSEC3 data is not yet a checked interval shape

**Classification:** current structural-validation gap relevant to reuse; exact
daemon consequences were not exercised. It must not be mistaken for proof of
a working exploit.

`vendor/hickory-net/src/dnssec/nsec3.rs:834` takes an owner's first label
through `Label::from_raw_bytes`, without decoding it to an algorithm-sized
digest. `vendor/hickory-proto/src/dnssec/rdata/nsec3.rs:404` permits a binary
next-hash length that fits the RDATA, rather than enforcing the selected
algorithm's digest length. `next_hashed_owner_name_base32` can return a label
for values of several lengths; `find_covering_record` at `nsec3.rs:742`
uses those values in interval ordering. The existing NSEC3 signer check at
`dnssec/mod.rs:1671` is useful, but proves the zone relation rather than this
hash-shape invariant.

[RFC 5155 §3](https://www.rfc-editor.org/rfc/rfc5155#section-3) defines the
owner as an encoded hash and the successor as the corresponding binary hash.
For supported SHA-1, a checked interval must have a 20-byte owner digest and
20-byte successor, with valid unpadded base32hex owner encoding, plus the same
authenticated zone and parameters. A record's valid signature does not make
malformed interval endpoints meaningful.

**Required change:** perform and retain explicit checked-shape validation
before interval indexing or role selection. Keep raw decode, unsupported
algorithm policy, malformed shape and authenticated proof completeness as
different results. Require a common authenticated zone even for an admissible
response with no SOA; reject ambiguous combinations rather than borrowing a
zone from whichever record is first. Bound record/name/signature counts before
cloning/index publication. The regression corpus should include independently
classified wrong-length/invalid-encoding/unsupported-algorithm cases as ordinary
invalid-input controls, without attack construction.

## Additional implementation gates for George

These are prerequisites for the proposed feature, not claims that absent code
already violates them.

| Area | Required disposition and safe initial scope |
| --- | --- |
| NODATA, ENT and NXDOMAIN | Exact owner with QTYPE/CNAME absent is NODATA, subject to independently known existence: RFC 4035 §5.4 says a validated NSEC and its signature prove NSEC/RRSIG existence regardless of those bitmap bits. Audit the direct bitmap branch at `dnssec/mod.rs:2503` for those queried types before reuse. Preserve NSEC next-name descendant evidence and NSEC3 empty bitmaps for empty non-terminals. NXDOMAIN requires the correct closest-encloser/next-closer and wildcard-absence combination. Do not turn a type denial into a name or descendant denial. Retain the existing NSEC ENT regressions at `dnssec/mod.rs:3176`. |
| Canonical intervals | Use canonical DNS name ordering, exclusive endpoints and verified same-zone wrap. Include apex/single-record chains, mixed case, escaped octets and exact endpoints. Do not copy the final reply's simplified contradiction guard into the synthesis engine. Its `nsec_covers` is an additional rejection guard, not a zone-aware proof selector. |
| Zone cuts and aliases | Parent-side proofs authorize DS absence at the cut, not other child data; child-apex proofs cannot deny DS. Retain DNAME/ancestor-delegation descendant restrictions and independently classify every cut. Initially exclude unsupported cuts, CNAME/DNAME-chain synthesis, wildcard-positive synthesis and RFC 8020 descendant cuts. The ordinary resolver remains the fallback. |
| NSEC3 policy and work | Review defaults explicitly: current main verification uses soft 100/hard 500 iterations (`dnssec/mod.rs:144`; `nsec3.rs:130`), while RFC 9276 permits more restrictive limits, including zero-iteration policy. Enforce a cumulative per-query budget for hashes, name candidates, proof scans, signatures and bytes; an iteration ceiling alone is insufficient. Cache repeated candidate hashes only inside the same zone/parameter context. |
| Helper contract | `verify_nsec3_insecure_delegation` has no independent iteration-budget argument, but its present caller first obtains the DS result through the main validated lookup. **A current iteration-limit bypass was not established.** Any future direct proof-cache caller must receive a checked/budgeted context instead of assuming this historical caller ordering. |
| Lifetimes and clocks | At each use take the minimum of remaining monotonic received TTLs, selected RRSIG TTL/Original TTL/current expiration, SOA TTL/MINIMUM and an explicit aggressive-cache policy maximum. RFC 8198 §5.4 recommends a maximum effective negative TTL of 10,800 seconds and reducing denial TTLs to SOA.MINIMUM when smaller; the dossier does not yet choose a maximum. Do not reset the clock on a cache hit or move proofs into stale serving. Recheck inception/expiration on the current wall clock and keep monotonic expiry independent of rollback. Test exact boundaries and DNS serial-time wrap. |
| Route/view/trust/policy | Current native `Key` has route, generation, class-bearing question and unchecked state (`native.rs:24`); separate backend construction partitions views/routes (`config.rs:351`). Give proof admission and lookup the same immutable ownership. An anchor identity/policy match alone is insufficient. Reconfiguration and trust/policy changes must replace the proof store, not merely its outer answer keys. |
| ECS | Current positive DS/DNSKEY sharing is deliberately different: those outbound validation questions omit ECS (`backend.rs:96`), unsolicited ECS is checked (`:185`), and the store contains no denials. Do not extend `ValidationContext`'s cross-ECS sharing to leaf-derived denial proofs. Initial proof reuse must be exact to the eligible ECS partition, with absent ECS, source /0, reported scope /0 and private view kept distinct. Use the existing scope eligibility/selection rules and checked admission; a prefix match alone is insufficient. |
| Authority generations | Preserve S05-B's exclusion of live child bindings. The outer answer key's generation does not automatically version an internal proof index. Continue excluding locally published authority cuts until its publication generation is part of proof ownership and lookup. |
| Resource/accounting | Separate proof budget from positive DS/DNSKEY and final-answer budgets. Charge parsed owners, RDATA, selected signatures, interval/hash indexes, keys and wire/serialization reservations before publication. Enforce per-store and per-zone limits and bounded cleanup. Evict data and every index atomically. No foreground seat should be consumed merely to purge an unbounded store. |
| Fallback and lifecycle | An incomplete, unsupported, expired, budget-exhausted or wrong-context proof lookup must produce an ordinary cache miss, not a fabricated negative or failure-cache entry. Publish one complete answer atomically. Preserve caller deadlines, sharing, cancellation, foreground reservation and worker publication rights. Perform the final selected-signature/context check at publication and again when serving. |
| Client output | Specify AD/CD/DO and EDE behavior explicitly. Return the necessary selected denial RRsets and signatures to DO clients, keep per-caller question spelling/ID, apply normal wire limits/TC behavior, and avoid carrying peer EDE/OPT/client data across synthesized answers. Preserve unrelated-key and diagnostic rejection. |

## Independently specified regression corpus

The following are **proposed subordinate case IDs**, all owned by
`S05-VALIDATION-002` / Q040 unless stated otherwise. They are recommendations,
not additions to the question/deviation registers or claims of execution.

Use a private synthetic zone family and a second independent signed zone with
independent keys. Freeze zone source, wire inputs, trust anchors, controlled
clock schedule and expected proof-role classification outside the Rust output
path. Have a separate reviewer derive expected rcode, security, selected roles,
TTLs, cache eligibility and required peer work from the zone/standards. An
independent authority implementation or independent verifier is corroborating
evidence; agreement with another resolver alone is not the oracle. Preserve the
existing pinned Technitium fixtures unchanged and record standards improvements
or original-evidence gaps separately in the deviation register.

| Proposed ID suffix | Required independently specified controls |
| --- | --- |
| `R8198-NSEC-EXACT` | Existing owner with missing requested type; requested type present; CNAME present; direct NXDOMAIN contradiction; NSEC/RRSIG types queried; correct class and foreign class. |
| `R8198-NSEC-NAME` | Complete NXDOMAIN; omission of either required role; deeper closest encloser; existing versus absent wildcard; one record serving multiple valid roles; independently incomplete combinations. |
| `R8198-ENT` | NSEC successor below the query proves ENT NODATA, not NXDOMAIN; deeper ENT; ordinary sibling; wrap-to-apex control. NSEC3 matching empty bitmap and wildcard inhibition at an existing ENT. |
| `R8198-CANONICAL` | Exact owner/next endpoints; zone wrap; single-owner chain; apex; mixed case; rootward label order; escaped octets; different zone. Expected order from an independent canonical-order oracle. |
| `R8198-DS-CUT` | Parent exact no-DS versus child-apex proof; NS/no-DS delegation; DS present; missing closest-provable-encloser; parent/child mixed proofs; secure and insecure enclosing zones. Includes F2. |
| `R8198-DNAME` | DNAME-owner valid NODATA and requested type present; names below DNAME; true delegation control; ordinary CNAME and bounded terminal-negative chain. Includes F4. |
| `R8198-NSEC3-ROLES` | Closest-encloser match, next-closer cover, wildcard match/cover, wrong candidate, exact bitmap denial, endpoint/wrap controls and positive wildcard validation. Test roles, not an assumed record count. |
| `R8198-NSEC3-OPTOUT` | Ordinary complete opt-out next-closer proofs with expected AD clear; missing-role controls; exact versus covering use; aggressive admission denied for every initial opt-out case. Includes F1/F2. |
| `R8198-NSEC3-SHAPE` | Different salts, iterations, algorithms and authenticated zones; valid separately but incompatible together; valid owner/digest lengths; independently invalid encoding/length; unsupported algorithm; allowed/disallowed flags. Includes F6. |
| `R8198-AUTHENTICATION` | Complete locally authenticated chain; same leaf with wrong/missing/changed DS; untrusted signer; wrong-key, invalid, expired and future signatures; spare unverified signature alongside a valid selected signature; unrelated signed RRsets; AD-only upstream assertion. |
| `R8198-LIFETIME` | Received proof/data/signature TTLs and SOA TTL/MINIMUM varied independently, including zero; Original TTL; exact inception/expiration; slow admission; wall-clock forward/backward movement; monotonic expiry; serial-time wrap; no hit-based renewal; expiry between selection and publication. |
| `R8198-ISOLATION` | Two views, two routes, ordinary/strict DNSSEC policy, trust generation, setup generation, DO/CD, IPv4/IPv6 ECS; absent/source-zero/reported-zero/overlap/exact-source combinations; authority publication change. Vary one boundary independently. |
| `R8198-BUDGET` | Entry, byte, per-zone and per-query work boundaries independently; forced eviction/index reclamation; simultaneous expiry; incomplete multi-record admission; budget exhaustion leaves ordinary resolution usable; no partial answer or leaked charge. |
| `R8198-LIFECYCLE` | Two new-name requests covered by one proof set, sharing/fallback, foreground progress during cleanup, independent caller deadlines, cancellation, worker timeout, late publication and expiry during fallback. |
| `R8198-WIRE` | DO/CD/AD matrix, client ID/case, UDP/TCP and encrypted routes, proof visibility, exact rendered TTLs, normal TC handling, diagnostic EDE exclusion and no unrelated additional data. |
| `DS-REUSE-RECEIVED-TTL` | S05-DNSKEY-REUSE / Q040/Q044: same-content DS and selected-RRSIG TTL shortening after a cached verdict, including zero, cache eviction and initial admission; corresponding DNSKEY and SOA/NSEC controls. Includes F3. |

For every future synthesis trial, prime by ordinary validated resolution, then
query a *different* name/type that the reviewed proof does or does not cover.
Compare a fresh cold ordinary-resolution control against the synthesized client
projection. Observe cache admission, selected role identities, decremented TTLs,
budget/accounting, and actual peer events separately. The priming query alone
cannot prove aggressive reuse. A same-question warm hit alone cannot prove it.
For unsupported or deliberately incomplete proof sets, verify an observed
upstream fallback. A positive control must establish that the peer observer
would report a request before interpreting a zero count.

Run the independently reviewed corpus with separate, isolated processes,
reverse proof/arrival/priming orders, and independently varied views. Mutation
controls should demonstrate that the comparator rejects one changed expected
interval endpoint, bitmap bit, proof owner, selected role, signature boundary,
namespace or peer observation. Keep such comparator controls distinct from
product correctness cases and preserve failed observations.

## S05-B disposition and review sequence

The positive authenticated cache has a sensible narrow initial surface: default
off, exact DS/DNSKEY questions, secure-only same-owner/class signed answers,
small hard budgets, discarded unrelated sections, anchor-object/policy checks,
and separate view/route construction. Sharing ECS variants is defensible for
this existing implementation because the validation questions suppress ECS and
the provider rejects unsolicited scoped data; it is not a precedent for denial
proof sharing. Requiring every retained signature to be Secure can cause a
conservative cache miss for otherwise valid alternate-signature answers. That
is an efficiency limitation, not a reason to admit unverified signatures.

Do not grant S05-B independent acceptance from the six existing tests or this
review. Resolve F3 on an exact candidate; repeat the direct signed tests and
applicable native/daemon positive, denial, PQ policy, ECS/view/CD, rollover and
configuration-generation comparisons with reuse both disabled and enabled.
Retain expired, failed, locally diagnostic, alias, truncated, oversized and
zero-lifetime non-admission controls. Advisory EDE metadata on an otherwise
valid positive answer is a separate existing admission policy; do not turn
OPT/EDE presence alone into a new blanket rejection rule. Preserve the
original-side peer-work gaps and pending
compatibility adjudication. These functional checks still supply no performance
or MC/DC credit by themselves.

Recommended review order:

1. George reviews F1–F6 and the proposed scope, correcting or accepting each
   finding against the pinned source and RFC rules. Resolve current-code
   correctness issues separately from feature design gaps.
2. Freeze the corpus and expected proof roles independently. Decide the initial
   opt-out exclusion, negative TTL maximum, NSEC3 policy/work budget, cut and
   alias exclusions, and view/ECS/generation ownership. Record a precise
   approved design scope before the requested implementation step.
3. Implement a checked-proof boundary and bounded separate store only within
   that approved scope. Keep unsupported situations on ordinary resolution.
   Require a separate immutable candidate comparison and independent code
   review before enabling synthesis.
4. Map actual project-owned critical Rust condition occurrences, including local
   vendored patches, to compiled observations for each release configuration.
   Include admission, role choice, opt-out, cut classification, lifetime,
   context/ECS eligibility, budgets, atomic publication and fallback decisions.
   Keep unsupported sites, the denominator and missing independence evidence
   visible. Synthetic truth tables and passing packets do not establish MC/DC.
5. Link the reviewed candidate, corpus identity, deviations, unresolved issues,
   independently supplied decision and slice acceptance record. Reopen affected
   source-bound evidence after the ongoing forwarding/runtime changes where
   their inputs overlap.

**Final disposition at `07365661`: RFC 8198 implementation/integration no-go;
S05-B independent acceptance pending; current negative-validation findings
require confirming functional evidence and independent disposition.** No claim
of George's approval, measured synthesis behavior or release readiness is made.
