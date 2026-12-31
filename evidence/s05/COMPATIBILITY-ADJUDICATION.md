# S05 compatibility deviation adjudication queue

Use the [selected reports](../README.md#selected-reports) for integrated
forwarding and the [checkpoint](../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for source applicability. The [follow-up suite](../../tools/reference/verify_s05_followups.py)
and independent compatibility decisions have separate requirements.

**S05 is open. All 94 deviations await independent review. None are approved.**

The [decision table](#decisions-for-independent-review) lists **47 deviations**
that need additional evidence and **47** with no further case-specific
measurement listed (—). Both groups still need the
[common checks](#common-requirements-before-a-decision).
The [deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
links each ID to its case, Technitium observation or gap, intended Rust
behavior, implementation, regressions and review status.

## Current-source freshness

<!-- replay status -->

- Selected [S05 integrated forwarding](integrated-forwarder-0ef9624d/build.json) from `0ef9624d`.
- [Replay at `c0a58dcd`](../material-improvements/replay-c0a58dcd.json) recorded `integrated-forwarder` as **failed**.
- [Replay at `c0a58dcd`](../material-improvements/replay-c0a58dcd.json) recorded `s05-followups` as **requalification required**.

<!-- end replay status -->

At `d5534219` the integrated comparison and all 43 follow-up checks
passed. The [baseline update](../material-improvements/REQUALIFICATION-CHECKPOINT.md#baseline-update-at-d5534219)
records the retry. These checks do not approve any of the 94 deviations.

### Earlier source checks

The integrated checker rejected the [`83de0832` build](integrated-forwarder-83de0832/build.json)
at `cc8d3421` after the [unsigned AAAA change](MI-039-PERSISTENT-CACHE.md).
The [PQ validation replay](DNSSEC-REPLAY-C1EE97D7.md) records accepted inputs
and excluded attempts.

The [forwarding replay at `4d5426ec`](integrated-forwarder-4d5426ec/README.md)
passed 134 release tests across five build roles and 162 daemons.
The [merged verification at `873a8b3a`](../material-improvements/verification-873a8b3a-s03-merge.json)
passed Q046 and Q045 before rejecting the schema-6 forwarding binding.
All 43 follow-up checks previously passed together at `0ffdc971`.

[Integrated forwarding](integrated-forwarder-68857437/README.md), the
[default cache and UDP checks](cache-default-68857437/README.md) and
[Q046 comparison](../material-improvements/q046-ownership-follow-up.md)
passed at `68857437`. The [plain retry](plain-retry-cache/README.md) and
[stale SOA](retry-and-soa/README.md) comparisons preserve the observed
differences in peer work and negative admission. The [cache trial](sieve-pressure-7d5d2f89/README.md)
measures admission under an uncontended lock. Independent review and
broader requalification remain open.

The earlier Q046 ownership merge at
`c9143453`, resource API doc comments and the DNAME correction at `6f3bb89a`
changed the complete source. The positive DNAME regression and its
52-daemon handoff passed at that revision.
The [checkpoint](../material-improvements/REQUALIFICATION-CHECKPOINT.md) preserves
the pre-merge denial/lifetime and handoff results and excludes both recent
VM108 attempts from performance qualification. The passing results below apply
to their recorded revisions; independent decisions remain open.

**Integrated verification passed at `ba9cdf55` through S07 transfer checks,
including 1,363 reference tests.** All 18 [registered campaigns](../campaign-inputs.json)
and all [40 additional checks](EVIDENCE-SYNERGIES.md#shared-setup-for-the-next-replay)
passed separately. The [integrated verifier](../../tools/reference/verify_evidence.py)
checks the recorded differences as well as exact matches. The
[earlier three comparisons](signed-original-90402015/README.md) cover
signed denials, positive lifetimes, outages and local authority controls.

The [native replay](NATIVE-REPLAY-A7330B6F.md), [DNSSEC interoperability](DNSSEC-REPLAY-A7330B6F.md),
[default cache](cache-default-48af38e9/README.md) and [signed cache](cache-signed-a7330b6f/README.md)
passed on the corrected runtime. The [VM108 repeat](../s15/vm108-cache-a7330b6f/README.md)
cleared the stop at `fa53ed8f`. It verified 557,056 replies and avoided
all 512 hot refetches. The [signed-route and multi-EDE replays](do-signature/README.md#replay-after-the-signature-expiry-correction)
also passed.

The [six signed schedules](SIGNED-ROUTES-A7330B6F.md) and
[twelve ECS comparisons](ECS-ROUTE-REPLAY-A7330B6F.md) supplied
19 checks, including the original zero-cap comparison. The
[capture corrections](ECS-ROUTE-REPLAY-A7330B6F.md#capture-failures-and-correction)
record the excluded attempts and the two repeated view schedules.
No decision or slice received independent approval from these runs.

The [zero-cap](native-zero-coexistence/README.md) and
[signed UDP denial](signed-zero-denial/README.md) checks each validate two
current-runtime captures against the same pinned original. All 16 schedules
in the [earlier expiry assessment](REPLY-EXPIRY-REQUALIFICATION-3D2DF51C.md)
now have fresh captures. The default checks require matching runtime sources.

### Earlier verification stops

At `7603beb4`, all 18 campaigns passed, but the integrated verifier stopped
at the [earlier zero-cap pair](resolver-ecs-cap-zero-native-d91aae8-pair.json).
The replacement runs verified zero-cap and unsolicited ECS, 360 minimized-name
replies and both stale-referral recovery orders.

At `1a2fcc90`, all 18 campaigns needed requalification. A
[fresh forwarding replay](integrated-forwarder-a7330b6f/README.md) cleared the
first stop. The [previous S03 inventory](../s03/current-refresh-d91aae8d/README.md)
then failed its runtime check. The [replacement](../s03/current-refresh-a7330b6f/README.md)
accounts for all 3,536 branch records. All 58 daemon profiles, 40 separate
[harness profiles](../s03/receive-harness-a7330b6f/README.md) and 18 dependent
feed profiles replayed. Eleven daemon pairs and ten harness pairs await review.

The [caller-deadline comparison](waiter-deadlines-a7330b6f/report.json)
matched all 32 reply hashes and retained ten upstream DO differences.
The [three signed denial schedules](#ordinary-dnssec-denial-validation)
passed on the corrected runtime. The [boundary check](../../tools/reference/verify_denial_bounds.py)
brings the number of additional S05 checks to 34.

### Earlier full verification

At `9226f9a0`, the [integrated verifier](../../tools/reference/verify_evidence.py)
passed through S07 transfer verification, including all 1,306 reference tests.
Separate runs passed all 18 [registered campaigns](../campaign-inputs.json)
and 33 additional S05 checks. The [input report](../../tools/reference/evidence_freshness.py)
found no changed or missing campaign inputs at `caec25ab`.
These checks verify the recorded observations, including known differences.

| Evidence at `9226f9a0` | Result and review scope |
| --- | --- |
| [Resolver and DNSSEC replay](RUNTIME-REPLAY-D91AAE8D.md) | The [default cache](cache-default-d91aae8d/README.md), [signed cache](cache-signed-d91aae8d/README.md), signed routes and multi-EDE reports passed on that runtime. The [two denial schedules](denial-corpus-647fc959/README.md) covered 65 of 97 corpus IDs. |
| [VM108 pressure replay](../s15/vm108-cache-d91aae8d/README.md) | All 557,056 replies passed. The candidate avoided 512 hot refetches. Both candidate runs used more CPU and reached higher observed memory high-water marks than either baseline run. Median cycle p99 ranges overlapped. Q042 service limits remain open. |
| [ECS routes and views](ECS-ROUTE-REPLAY-D91AAE8D.md) | 8,832 Rust processes covered 30,720 paired replies. Ten summaries matched the archived comparisons. The [shorter-source and absent-peer-ECS views](ECS-ROUTE-REPLAY-D91AAE8D.md#ttl-observations) differed only in TTL measurements, by at most one second on warm reads. |
| [Caller deadlines](RESOLVER-REPLAY-a0e0db54.md) | All 32 caller-deadline and 56 retry-deadline reply pairs matched byte for byte. The upstream DNSSEC OK (DO) flag differed in 10 and 18 profiles respectively. |
| [Forwarding](integrated-forwarder-d91aae8d/README.md) | All 57 release tests passed. Each signed run retained 32 RRSIG differences for review. |
| [S03 daemon](../s03/current-refresh-d91aae8d/README.md) and [transport harnesses](../s03/receive-harness-d91aae8d/README.md) | Five checks covered inventory, mapping and 58 daemon profiles. Three harnesses replayed 40 separate profiles. Eleven daemon pairs and ten harness pairs await independent review. |

### Earlier verification

<details>
<summary>Previous runtime checks, failures and comparison results</summary>

At `711d286d`, all 18 campaigns and 11 of 33 later S05 checks passed
separately. The verifier stopped at the [earlier VM108 replay](../s15/vm108-cache-608c18b5/README.md).
That replay and 21 other checks used evidence from before the DNSSEC
lifetime correction. The [new pressure run](../s15/vm108-cache-d91aae8d/README.md#memory-sampling-and-excluded-attempts)
records both excluded attempts and the complete repeat.

At `71da339c`, all 18 campaigns and three of the 33 later checks passed
separately. The verifier stopped at S05-NEG-MINIMIZED-001 because the
[earlier pair](RUNTIME-REPLAY-608C18B5.md#ecs-referrals-and-minimized-names)
predated the lifetime correction. The [replacement runs](RUNTIME-REPLAY-D91AAE8D.md#ecs-referrals-and-minimized-names)
covered 36 scenarios twice and verified 360 replies against the corrected runtime.

At `867d4f8b`, four of 18 campaigns passed. The integrated verifier still
stopped at the S03 inventory at `07908f32`. The input report flagged 15
campaigns then, including the [forwarder](../../tools/reference/verify_integrated_forwarder.py)
because seven checker files changed. The forwarder passed independently
with 94 authority controls, 512 signed ECS replies, 256 snapshots and 16
denial publications.

The [transport](../s03/current-refresh-13a8b0b8/README.md) and [feed](../s04/feed-status/decisions-13a8b0b8.json) reports from `13a8b0b8`
passed on `45e0ce2d` before the lifetime fix. At `c0047377`, the new
inventory passed, but the earlier feed executable did not match. The
[replacement feed capture](../s04/feed-status/decisions-d91aae8d.json)
passed at `051870fd`.

At `3604b074`, 13 of 18 registered campaigns and all 32 then-existing later
checks passed separately on their recorded builds. Results below remain tied
to those builds.

| Verified scope | Result |
| --- | --- |
| [Integrated forwarding](integrated-forwarder-608c18b5/README.md) | 57 release tests passed. Each signed run reproduced 109 ordered results with 32 signature differences pending review. Encrypted ECS covered 512 replies and 256 selections. |
| [Nine resolver and authority campaigns](RESOLVER-REPLAY-57dc821a.md) | Both producers used the same runtime. All 56 paired retry replies matched. The upstream DNSSEC OK (DO) flag differed on the first attempt in 18 profiles. Two incomplete timing runs were excluded. |
| [Default-feature cache](cache-default-608c18b5/README.md) | 13 schedules ran across 72 daemons. Eight port-reuse trials ignored delayed UDP replies and served the new answer warm without extra peer work. |
| [Signed cache](cache-signed-608c18b5/README.md) | Each pass covered 180 private-source and public-control routes. The separate iterative and signed UDP checks covered 48 daemon processes and 48 replies respectively. |
| [ECS, referrals and DNSSEC](RUNTIME-REPLAY-608C18B5.md) | The 42 algorithm and 55 policy cases passed twice. A replacement cross-zone pair matched all 120 typed replies and peer work after the initial pair differed by one root NS query. |
| [Encrypted padding](encrypted-padding/README.md) and [plain retry](plain-retry-cache/README.md) | Two ordinary daemon runs verified 16 replies without leaked padding. The retry comparison reproduced the DO=1 warm refetch difference in both Rust builds. |
| [Cache and signed routes](RUNTIME-REPLAY-608C18B5.md#cache-and-signed-route-comparisons) | Six workloads across 760 Rust processes reproduced the recorded differences. Separate checks covered 48 signed-route daemons and four multi-EDE processes. |
| [ECS routes and views](ECS-ROUTE-REPLAY-608C18B5.md) | 8,832 fresh Rust processes covered 30,720 paired replies. Ten summaries matched the archive. Two changed only in TTL measurements, with warm differences of at most one second. |
| [VM108 cache pressure](../s15/vm108-cache-608c18b5/README.md) | Four release processes verified 557,056 replies. The baseline refetched the hot name 512 times and the candidate never did. The candidate used more CPU and had higher peak RSS in both runs. An [earlier attempt](../s15/vm108-cache-608c18b5/README.md#excluded-attempt) failed the RSS check and was excluded. |
| [S03 UDP receive harness](../s03/receive-harness-70cfa3fb/README.md) | All 12 raw profiles replayed after moving the producer checkout. The two candidate condition pairs await independent review. |

</details>

### Earlier comparisons

The [earlier resolver replay](RESOLVER-REPLAY-74d2b654.md) and
[ECS and DNSSEC results](RUNTIME-REPLAY-06127C1F.md) apply to their
recorded builds. For `S05-STALE-SCOPE`, a [changed-CNAME refresh](integrated-forwarder-8c282fed/README.md#timing-and-reproduction)
returned stale A data. After the fix, [four concurrent runs](../material-improvements/README.md#ecs-stale-refresh-at-79e55d3b)
returned the zero-TTL CNAME and target A before recovery with the original
200 ms stale wait. The [later cache-state replay](cache-state-a7330b6f/report.json)
ran serially.

### Ordinary DNSSEC denial validation

The [comparison at `e2446ad6`](signed-original-e2446ad6/README.md)
repeated the ordinary corpus, bounds and lifetimes, the 26 complementary
questions, the iteration sweep and the insecure-child controls. Three
differences and seven scope gaps remain for review.

**The [three signed schedules](denial-corpus-8564f04e/README.md) exercised
71 of 97 Q040 corpus IDs.** The [complementary handoff](denial-handoff/README.md)
ran the other 26 questions in both orders with live authority, 52 fresh processes,
142 resolver replies, 142 interleaved local authority replies and 442 physical peer exchanges at `a0ed595b`. Three difference categories and eight
scope gaps remain open, with no new accepted-ID credit. The [DNAME correction](dname-resolution/README.md)
now returns authenticated NOERROR cold and warm; its pre-fix SERVFAIL is separately archived. The separate [child-completion control](insecure-child-control/README.md)
verifies unsigned MX completion and rejects incomplete or signed-child mismatches
across eight fresh daemons, 40 resolver replies, 40 authority controls and 104
physical exchanges. Bare-referral behavior, truncated AD and the remaining
variations still need disposition. The daemon at
`8564f04e` repeated the [59 ordinary cases](denial-corpus-608c18b5/README.md#coverage)
and [six DS lifetime cases](denial-corpus-647fc959/README.md#paired-observations).
The [new schedule](denial-corpus-8564f04e/README.md#observations) added five
signature and TTL cases and one NSEC3 case. Each build ran 36 profiles in
both orders across 72 processes and 192 replies.

The [pinned comparison](signed-original-90402015/README.md) repeated the 77 ordinary
profiles in both orders. Of 322 client replies, 184 matched on flags and
116 matched on both flags and extended error codes. [With reporting off](signed-original-90402015/README.md#ttl-and-signature-boundaries),
all 192 Rust boundary replies matched the reporting-on schedule alongside
192 local authority replies. These comparisons extend existing IDs.

| Complementary scope | IDs | Remaining checks |
| --- | ---: | --- |
| Denial proofs and wire behavior | 8 | Ordinary DS, alias, opt-out, completed insecure-child lookup and metadata controls have observations. Review the corrected positive DNAME comparison and remaining alias variants, bare-referral disposition, truncated AD and remaining proof variations. |
| Signature and proof lifetimes | 1 | Strict expiry across publication has a live ordinary-path control. Retain the original comparison and remaining boundary variations for review. |
| Isolation, budgets and lifecycle | 17 | Ordinary same-name views, roots, ECS, cancellation, timeout recovery and cache pressure have observations. Dynamic reconfiguration, soft iteration limits and aggressive-store budgets, transactions, indexes and concurrent cleanup remain open. |

At exact signature expiration, the [earlier daemon](denial-corpus-8564f04e/bounds-before.json.gz)
returned SERVFAIL with EDE 6 and retained the failure. After the
[resolver correction](../../crates/tdns-resolver/src/reply.rs#L64), fresh
NSEC and NSEC3 replies returned authenticated NXDOMAIN with TTL zero.
[Immediate repeats](denial-corpus-8564f04e/bounds.json.gz) fetched the leaf
and DNSKEY again. Neither answer nor failure remained cached.
The [Rust regression](../../crates/tdns-resolver/src/reply.rs#L1146) checks
strict expiry for reuse, including serial wraparound. In [20 outage trials](stale-ttl-d465cf5e/README.md#exact-signature-expiry),
the daemon withheld previously cached denials and stale A and AAAA at
the exact expiration second. Each refetch returned SERVFAIL with AD clear.
These trials extend an existing corpus ID.

The [earlier correction record](RFC8198-IMPLEMENTATION-CORRECTIONS.md)
reports 17 passing denial tests and a passing resolver suite at `bb03ab7b`.
After disk exhaustion interrupted the first retries, the workspace passed
1,080 tests with 16 ignored. All-target Clippy passed with default features
and with DNSCrypt. The [later lifetime correction](denial-corpus-647fc959/README.md#regression-and-coverage)
records 1,121 workspace tests passed, 16 ignored, and passing formatting
and all-target Clippy checks. The runtime at `a7330b6f` passed
formatting, both Clippy configurations and 1,122
workspace tests with 16 ignored. The exact-owner NSEC and parent-zone interval
regressions reproduced before correction. The sibling-zone wrap was a
negative control. Endpoint checks alone cannot establish signer identity
across nested zones.

<details>
<summary>Question differences between the daemon replay and earlier library tests</summary>

The daemon used the corpus questions. The [library fixtures](../../crates/tdns-resolver/tests/denial_review.rs)
used the questions on the right.

| Case under `S05-VALIDATION-002` | Corpus and daemon replay | Earlier library fixture |
| --- | --- | --- |
| `R8198-NSEC3-ROLES/published-wildcard-positive` | `a.z.w.example. MX` | `a.z.w.example. A` |
| `R8198-DS-CUT/optout-complete-cpe` and `optout-missing-cpe` | `c.example. DS` | `a.example. DS` |
| `R8198-DNAME/owner-missing-a` | `redir.corpus.example. A` | `ns1.example. A` |
| `R8198-DNAME/descendant-denial` | `leaf.redir.corpus.example. A` | `child.ns1.example. A` |
| `R8198-NSEC3-SHAPE/valid-shape` | `absent.corpus.example. A`, NXDOMAIN | `ns1.example. MX`, NODATA |

</details>

A second name covered by the same NSEC or NSEC3 intervals still reached
the peer in both passes. Direct RRSIG requests returned REFUSED before
validation. Unknown NSEC3 algorithms and disallowed flags produced
timeout diagnostics. Neither outcome proves validator rejection.

Aggressive proof admission and negative synthesis remain disabled. [Q040 and S05-D](RFC8198-REVIEW.md)
remain open pending the other 26 cases, further integration
and review by George Dietrichsbruckner (MacArthur). No reviewer disposition
has been recorded.

### Forwarding-index comparison status

The [Q033 replay at `1024c3eb`](forwarding-index-1024c3eb/report.json)
ran both original passes before the indexed, linear and observer variants.
The index and prior scanner each matched all 480 selector rows per pass.
Six Rust daemon runs matched client bytes, selected peers and upstream
work across 769 UDP exchanges each. The [original campaign](forwarding-index-current/README.md)
and [previous replay](forwarding-index-57dc821a/report.json) retain their
own build identities. Private callbacks, encrypted forwarding, validation,
reload and representative load remain outside this comparison.

## Evidence by tested revision

The [S05/S06 handoff](../../technitiumdns-rs/Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff)
links the earlier comparisons. Each result applies to its recorded build and schedule.
Integrated S05/S06 acceptance remains open.

- **Q025/Q026, caller capacity and deadlines.** The [native library matrix](native-waiter-lifecycle-beb8f437/report.json)
  records attachment, limits 1/2/4/512, future cancellation and deadlines.
  [Original continuations](original-waiter-lifecycle/README.md) prove attachment
  through 513 callers. The [6,000 ms worker replay](waiter-deadlines-df0cf46b/report.json)
  preserves shared work after the first caller expires across all four UDP/TCP
  caller pairings. The [default-worker replay](waiter-retry-deadlines-228c44ed/report.json)
  adds 48 deadline trials and eight controls with 6,000 ms callers and the
  observed 12,000 ms native worker default. Both late-EDNS response orders preserve
  the survivor and warm `.73` answer. All 56 original/stock paired replies match
  byte-for-byte on the recorded source manifest. Original capacity beyond 513,
  other expiry schedules, daemon socket cancellation,
  representative load and structural coverage remain open.
  In [eight mixed UDP/TCP trials](background-87ce2fb2/README.md#mixed-udp-and-tcp-pressure),
  a foreground miss, its two joiners, the queued name and a retry all
  completed while both background exchanges remained held. Each run
  recorded 32 queue and 16 waiter rejections.
- **Q027, stale answers.** The [admission checks](resolver-admission-cache-68700e9.json)
  covered positive and negative cache entries at that revision. The
  [admission refresh](admission-cache-a7330b6f/report.json) repeats all
  eight daemons, 48 client outcomes and 24 publication/read snapshots, with
  identical typed wire results and unchanged original differences. Stale-state
  extensions and other routes remain open. At `a60e9b9b`, Rust retained
  stale A after an incomplete referral and [cleared retry on replacement](resolver-stale-referral-recovery-a60e9b9.json)
  in both deadline orders. Technitium returned empty NOERROR on referral.
  The [configured TTL comparison](stale-ttl-d465cf5e/README.md) found 36
  differences in 108 paired replies. The [counter replay](stale-ttl-d465cf5e/README.md#cache-state-and-counters)
  reconciled 240 requests with 152 peer exchanges.
- **Q033, forwarding.** The [DoQ snapshot](doq-views-1024c3eb/report.json)
  matches 56 replies in eight daemons. The [native routing/referral snapshot](../s06/native-integration-1024c3eb/report.json)
  repeats 80 cold/warm routing pairs per pass and both referral profiles.
  The six stricter forwarding refusals and two unbound child referrals are
  tracked as pending `S06-FWD-RECURSION-PERMISSION` and
  `S06-EXPLICIT-DELEGATION-BINDING` decisions. These native results do not qualify
  the separate [legacy forwarding index](FORWARDING-INDEX.md). Its
  [original-first campaign](#forwarding-index-comparison-status) covered
  the scoped selector and UDP daemon comparison. Independent
  compatibility review and broader integrated acceptance also remain open.
- **Q043, ECS.** [Six signed DoT and DoH/2 schedules](../../technitiumdns-rs/Technitium-Rust-DNS-Checks.md#q043--ecs-cache-scope-selection)
  covered overlap, expiry, exact sources and zero caps across 512 stock and
  instrumented replies and 256 cache selections. [TTL-zero denials](RESOLVER-STALE-ZERO-DENIAL.md#integrated-replay-at-68700e9)
  covered unsigned UDP. The [replay at `a7330b6f`](integrated-forwarder-a7330b6f/README.md)
  repeated all six encrypted schedules and the unsigned UDP checks. The [signed scoped follow-up](signed-zero-denial/README.md)
  repeats both denial types and ECS families with validation off/on. Other route
  and view combinations remain open.
  The [encrypted extension](encrypted-zero-denial/README.md) adds default,
  conditional and named DoT/DoH2 routes with live default/rule controls.
  The [IPv6 encrypted denial extension](ipv6-encrypted-zero-denial/README.md) adds 384 processes, fresh matching originals, independent proofs and physical socket/route observations.
  The [CD/checked route matrix](checked-ecs-routes/README.md) repeats the six-query
  valid/altered-signature schedule across all 12 supported positions in both
  ECS families, with direct cache state and separate original parent controls.
  The [route and view replay](ECS-ROUTE-REPLAY-A7330B6F.md) checks shorter
  sources, expiry, source zero, capped echoes and overlapping scopes
  against frozen Technitium controls.
- **Q044, DNSSEC.** The [42-workload algorithm suite](pq-dnssec-algorithms-a7330b6.json)
  and [55-scenario policy suite](pq-dnssec-policy-a7330b6.json) each passed twice.
  The [positive original comparison](pinned-pq-positive/README.md) adds 36
  trials with independent fixture verification. Original PQ-only paths were
  Insecure. Rust validated them. Original mixed-DS cold AD was clear, then set
  warm. Negative, anchor and rollover comparisons remain separate.
  [Interoperability results](DNSSEC-REPLAY-A7330B6F.md)
  cover BIND, PowerDNS and algorithm-19 rollover. Invalid cross-zone proofs
  and rollovers with divergent policy verdicts still need coverage.

The [cache and authority replay](cache-state/README.md) covered 13 schedules,
literal UDP port reuse and the reconstructed malformed-packet regression.
The [signed follow-up](do-signature/README.md#replay-after-the-signature-expiry-correction)
rechecked the original DO field and semantic denials alongside a live authority. The later
[cache-state comparison](cache-state-a7330b6f/report.json) covered
52 trials across 72 daemons with 108 snapshots. All eight [port-reuse trials](cache-default-48af38e9/README.md#s05-sharing-002)
confirmed warm selection after delayed packets. The
[signed authority checks](integrated-forwarder-a7330b6f/README.md)
passed on the corrected runtime.

## Common requirements before a decision

The [material-improvement ledger](OPERATIONAL-IMPROVEMENTS.md) tracks S05-A
through S05-E. The [shared campaign plan](EVIDENCE-SYNERGIES.md) identifies
where cases can share builds and observers. Each case still needs its own
observations and review.

| Requirement | Remaining evidence or action |
| --- | --- |
| Integrated comparisons | Finish the [integrated reruns](../../technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates), including recursion suppression (Q009) and egress changes (Q031) through the resolver. Preserve historical results and failed attempts. |
| S05/S06 handoff | [Repeat shared work, cancellation, publication, cache charging and retirement](../../technitiumdns-rs/Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) with resource reporting off and on. Repeat Q048 and Q049 with live authority. |
| Operational qualification | Agree on Q042 service limits and a representative workload before assessing sustained load, lock and admission costs, or session capacity. |
| Structural coverage | Measure condition occurrences on the current build and review the proposed MC/DC pairs against the complete set of critical decisions. |
| Independent review and acceptance | Record the reviewer, candidate commit, original and Rust observations or explicit reference gap, field-level decision and applicable passing integrated rerun. Link a reviewed slice acceptance record before accepting S05. |

## Decisions for independent review

**Remaining evidence** lists additional comparisons or measurements for each
case. **Decision** states the question for the reviewer. Report deliberate
differences separately from compatibility matches.

| ID | Engineering disposition | Remaining evidence | Decision |
| --- | --- | --- | --- |
| S05-ADAPTIVE-UPSTREAM | Peer checks exercised latency preference, bounded recovery probes and retry spacing. The [release replay](integrated-forwarder-a7330b6f/README.md) verified a single-peer query and rejected a zero retry minimum and conflicting health options. | Compare configured behavior with pinned Technitium and replay under representative load and integrated conditions. | Should Rust offer latency-based selection and demand-driven recovery with configurable retry spacing? |
| S05-VALIDATION-TTL-CAP | [Technitium](signed-original-90402015/README.md#ttl-and-signature-boundaries) refetched expired DS and DNSKEY data but kept AD with EDE 3 when only the signature TTL elapsed. At exact expiration it returned fresh denials at TTL 60. Rust returned TTL zero and refetched. All 192 Rust replies matched with reporting on and off. | — | Should the shortest applicable data, signature and proof lifetime cap reuse? |
| S05-NSEC3-OPTOUT-AD | [Technitium](signed-original-90402015/README.md#denial-proofs-and-peer-work) set AD on the opt-out name error and wildcard answers. Rust cleared AD for opt-out dependence and retained AD for the non-opt-out and exact-owner controls. The [independent iterative control](insecure-child-control/README.md) completes the unsigned child with AD clear and rejects missing closest-encloser, missing opt-out and positive-DS controls on checked reads in both CD orders. | Review the bare recursive-peer referral separately from completed child lookup; original comparison and independent review remain open. | Should opt-out dependence clear AD while preserving the proof records’ secure status? |
| S05-DS-OPTOUT-COMPLETE | [Technitium](signed-original-90402015/README.md#denial-proofs-and-peer-work) set AD with complete and incomplete opt-out DS proofs. The incomplete proof carried EDE 12 and failed on repeat. Rust cleared AD on the complete proof and rejected the incomplete proof immediately. [Current-source two-order daemon handoff](denial-handoff/00567608-report.json.gz) captured at `00567608` also checks signed child-apex and mixed parent/child DS-cut denials with a live local-authority control; both returned SERVFAIL with AD clear and stayed warm without a cached answer entry. The current-source Q040 verifier passes at `00567608`. | Independent review of the DS-cut cases, EDE and peer-work differences. | Should Rust reject a covering opt-out record alone as insufficient for DS NODATA? |
| S05-DNAME-OWNER-NODATA | [Both resolvers](signed-original-90402015/README.md#denial-proofs-and-peer-work) authenticated A NODATA at the DNAME owner. Below it Technitium returned authenticated NXDOMAIN for NSEC and NSEC3. Only NSEC3 failed on repeat. Rust rejected both denials. | The positive DNAME regression and current cold/warm daemon case pass. Complete the independent original redirection capture, further alias/negative and iterative variants, and review the existing terminal-denial comparison. | Should DNAME permit exact-owner NODATA while preventing denial below the owner? |
| S05-NSEC3-INTERVAL-CONTEXT | [Technitium](signed-original-90402015/README.md#denial-proofs-and-peer-work) authenticated malformed endpoints, mixed salt or iteration counts and both orders of two complete chains. Rust rejected them. Both accepted each complete chain separately. The [integrated replay](signed-original-90402015/README.md#ttl-and-signature-boundaries) confirmed the complete-chain controls. | Trace unknown-algorithm and disallowed-flag timeouts and repeat the malformed cases with integrated authority. | Should every proof role require valid endpoints and the same zone, algorithm, salt and iteration count? |
| S05-NSEC-SELF-RRSIG | Across [five bitmaps](signed-original-90402015/README.md#denial-proofs-and-peer-work), Technitium returned authenticated NSEC NODATA cold. With the NSEC bit set it added EDE 12 and failed on repeat. Rust returned SERVFAIL throughout. Both refused RRSIG without peer traffic. The [library tests](../../crates/tdns-resolver/tests/denial_review.rs) exercised both validator paths. | — | Should Rust reject both NODATA claims regardless of the bitmap? |
| S05-NSEC-ZONE-CONTEXT | With a child SOA, [Technitium](signed-original-90402015/README.md#denial-proofs-and-peer-work) authenticated both the parent interval and sibling wrap. Rust rejected both. Only the parent reproduced the pre-fix error. | Verify signer identity when nested zones share a namespace and both endpoints lie inside the child. | Are the endpoint checks sufficient to bind a denial to the correct zone? |
| S05-AUTHENTICATED-REUSE | Signed checks cover opt-in DS and DNSKEY reuse within a route and view. The [paired replay](denial-corpus-647fc959/README.md#paired-observations) tested reuse off and with one entry. Zero-lifetime DS data left the cached parent key and its byte charge unchanged. | Compare configured behavior with pinned Technitium, complete the policy matrix and repeat integrated validation. | Should eligible queries share authenticated data under the tested trust, policy, lifetime and isolation limits? |
| S05-BACKGROUND-RESERVATION | [Technitium and Rust](background-87ce2fb2/README.md) queued a miss behind a held prefetch or refresh with one worker and no reservation. Reserving that worker or disabling the selected class let the miss proceed but kept the old answer. With three workers, one reserved, foreground and background work both progressed. | — | Should background work start only when both its class limit and the foreground reservation permit it? |
| S05-STALE-REPLY-TTL | [At zero](stale-ttl-d465cf5e/README.md), Rust served stale data and Technitium waited. After failure Rust kept TTL 7 while Technitium reset it to 10 or 15. Rust accepts up to 86,400 seconds, Technitium 300. Rust withheld expired signatures. [Downstream probes](RESOLVER-STALE-REFERRAL.md#downstream-cache-after-recovery) found both stale TTLs 7 and 30 could outlive recovery on either server. | — | Should Rust allow an independent stale TTL while retaining the existing default and signature limits? |
| S05-DOQ-SESSION-ISOLATION | [Technitium](DOQ-REUSE-AND-CACHE-PRESSURE.md) shared one connection across two groups. The [recorded Rust replay](doq-views-1024c3eb/report.json) matches 56 original replies in eight daemons, opening five connections by default or two with reuse, one per view. The historical [one-slot peer](../s03/DOQ-CACHE-RELEASE.md) refused the second view without a DNS query; the first still worked and the second recovered after peer restart. | Map remaining release conditions and check peer capacity under representative load. | Should opt-in reuse isolate sessions by view even when a peer limits concurrent connections? |
| S05-NATIVE-EXPIRED-EVICTION | [Technitium](DOQ-REUSE-AND-CACHE-PRESSURE.md) temporarily retained three entries at a limit of two. Rust enforces entry and byte limits, preferring entries past their stale deadline in the first 16 FIFO positions. In [paired mixed-TTL trials](../s15/doq-cache-qualification/README.md), hot refetches fell from 128 to zero. The [VM108 repeat](../s15/vm108-cache-a7330b6f/README.md) avoided all 512 hot refetches at higher CPU and memory cost. Median cycle p99 ranges overlapped. The [scoped expiry comparison](broad-expiry-routes/README.md) also verifies counts `[1,2,1,1]` and exact release of the expired broad charge while the narrow answer remains selected. The [pressure replay](cache-maintenance-1024c3eb/report.json) matches eight original replies beside two local-authority answers. Six library processes separately verify refreshed expiry, byte-pressure victims and FIFO fallback. | Production-representative pressure, longer soak and isolated admission/lock cost beyond end-to-end churn p99. | Should Rust enforce hard limits and check up to 16 FIFO positions for expired retention deadlines, and which Q042 service limits apply? |
| S05-NATIVE-ECS-PRIVATE-WARM | Rust preserves scope-zero client ECS on cold and warm replies, while [Technitium](RESOLVER-ECS-PRIVATE.md) omitted warm ECS. The [repeated route matrix](cache-signed-a7330b6f/README.md) covers 180 private-source and public-control cases per pass across all default, conditional and named UDP/TCP/DoT/DoH positions, with both validation modes and direct cache observations. [Startup controls](iterative-cache-boundary/README.md) reject ECS for iterative and DNSCrypt routes. | — | Should Rust answer with a consistent warm echo despite RFC 7871 §7.5 recommending REFUSED? |
| S05-NATIVE-ECS-INFER-SPECIAL | The [combined campaign](special-source-cap-routes/README.md) verifies 26 inferred source classes at all 12 native positions with validation off/on. Original infers ECS for 14 classes that Rust suppresses, including documentation, benchmarking, protocol/anycast exceptions and transition ranges. Distinct signed peer answers expose original scoped `.85` versus native unscoped `.84` reuse. Direct observations bind source keys, actual selection and accounting. | — | Does the privacy benefit justify sharing the unscoped answer across these sources? |
| S05-NATIVE-ECS-CAP0 | The [64-profile original/Rust comparison](native-zero-coexistence/README.md#matching-pinned-original) measures both entry classes together and independent expiry. For explicit source zero, Technitium selects the unscoped `.10`/`.11`; Rust selects covering `.20`/`.21`. Cold and refreshed covering replies use original source `/0` versus Rust’s caller prefix. Both keep the live sibling usable and refetch the expired class. | — | Should Rust preserve the caller’s cold prefix and select the covering `/0` answer for explicit source zero despite the original’s unscoped choice? |
| S05-NATIVE-ECS-EXPLICIT-0NET | [Technitium](RESOLVER-ECS-ZERO-BOUNDARIES.md) forwarded the explicit 0.0.0.0/8 prefix and cached scope /8. Rust withheld it, returning source /8 and scope /0. Both made one cold and zero warm peer requests. The [observer pair](cache-state/explicit_0net.json) confirmed unscoped publication and warm selection. | — | Should the special-use guard suppress explicit 0.0.0.0/8 ECS upstream? |
| S05-ECS-UNSOLICITED | Technitium accepted an [unsolicited scoped answer](resolver-iterative-unsolicited-ecs-reference.json) and reused it across clients. Rust [rejects it before admission](NATIVE-ECS-BOUNDARY.md#unsolicited-peer-ecs-while-native-ecs-is-disabled). The [iterative replay](resolver-iterative-unsolicited-ecs-native-a7330b6-pair.json) covered both validation settings. The [observer pair](iterative-cache-boundary/README.md) confirmed no admitted answer and one retained failure. The [valid retry](iterative-recovery/README.md) replaced that failure and served the new signed A warm. | Original recovery after repair, remaining supported Q043 route/view combinations and immutable reproduction of the historical multi-target and mixed-failure regressions. | Should a peer reply with unrequested ECS be excluded from the global cache and treated as invalid? |
| S05-ITERATIVE-DO-SIGNATURE | For iterative DO=1 with validation off, Technitium returned A with AD clear and response DO=0; Rust returned the supplied RRSIG and DO=1. The [fresh original pair and matched Rust replays](do-signature/README.md) type cold, warm and CD fields and preserve five versus four cold peer requests. [Cache observers](iterative-cache-boundary/README.md) confirmed unscoped signature-capable entries and checked/CD selection. | — | Should Rust expose the signature and retain its four cold peer requests compared with Technitium’s five? |
| S05-DO-UNVALIDATED-RRSIG | The [earlier conditional captures](do-signature/README.md) keep original global validation on: target-off replies retain DO=1 and omit RRSIG. The [encrypted route matrix](encrypted-zero-denial/README.md#results) sets original global and target validation off: original clears DO and omits RRSIG/NSEC on default and forwarder-zone paths. Rust retains client DO and supplied proofs; AD stays clear. | — | Which DO and RRSIG fields should nonvalidating replies expose? |
| S05-UPSTREAM-DO | All 73 recursive peer requests had DO set in the [Rust matrix](resolver-native-route-do-candidate.json) and clear in the [pinned job](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50446630139/job/155655053557). Peer counts matched. [Matched signed DoT and DoH/2 captures](do-signature/README.md) also record DO, answers and warm peer work. The [default-worker matrix](waiter-retry-deadlines-228c44ed/report.json) adds 18 matching unsigned UDP profiles: first-attempt DO differs while both plain retries omit OPT. | Signed-answer and peer-work comparisons for DNSCrypt and DoQ. | Should recursive requests set DO to populate a shared cache with signatures? |
| S05-ECS-ZERO-COLLISION | Rust retains source-zero special and covering /0 entries separately. The [route chronology](source-zero-routes/README.md) records the original core’s unscoped versus native covering selection. The [2,344-process lifecycle matrix](source-zero-views/README.md) adds both views, client/ECS and upstream families at all 12 positions. Native state keeps four distinct keys despite identical /0 networks, releases only the expired key/index/charge and selects the surviving or refreshed object. Original app groups retain one private answer per view. | — | Should a live global entry take precedence when both entries can answer a source-zero client? |
| S05-ECS-LONGEST | Technitium chooses the broader live scope; Rust chooses the narrower eligible scope. The [signed two-view trials](RESOLVER-DOT-ECS-CANDIDATE.md#signed-doh-overlap-and-exact-source-fallback) cover both insertion orders and expiry. The [narrow-first query forms](exact-overlap-routes/README.md) and [held broad-first campaign](broad-first-routes/README.md) extend selection to all 12 positions, both client/ECS families, validation off/on and DO-set/DO-clear forms, with actual selection, retained keys, scope indexes and charges. The [2,320-process two-view matrix](overlap-views/README.md) adds actual narrow-first selection across both upstream families, DO forms and first-view orders; original groups retain one private answer per view. | Held broad-first overlap across views and remaining Q043 source combinations. | Should Rust prefer the narrower eligible scope in both families and insertion orders? |
| S05-ECS-COVERING-SHORT-SOURCE | The [live](short-source-routes/README.md), [outside-expiry](expired-short-source/README.md), [inside-expiry](expired-inside-source/README.md) and [view](short-source-views/README.md) matrices cover all 12 native positions, both client/ECS families and validation settings with direct state. Rust selects live narrow data and serves eligible stale data with TTL 30/EDE 3. Original plain-core reads refetch or wait; its forwarding groups preserve their own live/stale answers. Outside clients receive fresh data after refresh. Alternating views keep both answers separate through replacement. | — | Should the socket address establish eligibility under RFC 7871 §7.3.2, including stale fallback while an eligible refresh is held? |
| S05-ECS-EXPIRED | The [290-process broad-expiry comparison](broad-expiry-routes/README.md) covers all 12 positions, both client/ECS families and validation settings with stale serving off. Rust selects the live narrow answer with zero new peer work and removes the expired broad entry, scope index and byte charge. Technitium retains the live narrow entry but fetches a new global answer. | — | Should the live narrower entry remain usable after broad expiry? |
| S05-ECS-EXACT | The [1170-process query-form campaign](exact-overlap-routes/README.md) extends the frozen signed exact-source schedule across all 12 positions, both client/ECS families, validation off/on and DO-set/DO-clear requests. Original reuses shorter `.13` for the host source; Rust fetches covering `.14` and later prefers it while retaining both exact objects. Direct selection, separate source/network/report metadata and unchanged warm charges are observed. | — | Should a longer source miss an exact entry even when its address falls inside that prefix? |
| S05-CNAME-NEGATIVE-SOA-TTL | [Technitium](resolver-cname-negative-reference.json) returned CNAME and SOA TTL 60 and cached the denial for 45 seconds. [Rust](resolver-cname-negative-native-corrected-pair.json) returned TTLs 60 and 45 under [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html#section-3), with one extra cold alias request and zero warm requests. The [pool observer](cache-state/cname_negative.json) retained the combined scoped answer at TTL 45. | Separate alias and terminal RRset cache records, signed validation and broader ECS coverage. | Should the terminal SOA retain its own negative TTL despite the extra cold request? |
| S05-ECS-CAP-REPLY | [Technitium](CACHE-ADMISSION-REVIEW.md#pinned-disjoint-ecs-ttl-zero-refresh) echoed /24 cold and /25 warm. [Rust](resolver-ecs-stale-zero-ttl-daemon-candidate-a.json) and its [repeat](resolver-ecs-stale-zero-ttl-daemon-candidate-b.json) preserved /25 with scope /24. The [signed pair](RESOLVER-VALIDATION-ECS-NATIVE.md) also showed cold /24 versus /32 echoes. The [TTL-zero observer](cache-state/ecs_stale_zero_ttl.json) confirmed overlapping-entry removal and disjoint selection. The [12-position CD/checked matrix](checked-ecs-routes/README.md) reproduces cold capped versus caller-prefix echoes in both ECS families. The [combined cap profiles](special-source-cap-routes/README.md) repeat cold/warm source and reported-scope provenance across all 12 positions with validation off/on. | Additional views, shorter-source and IPv6-upstream combinations in Q043. | Should both replies preserve the client source and report the upstream scope? |
| S05-ECS-CD-AD | [292-process comparison](checked-ecs-routes/README.md) covers default, conditional and named UDP/TCP/DoT/DoH2 routes in both ECS families, including four original parent controls. Technitium validates during CD and sets AD on valid data. Rust leaves unchecked CD replies clear and sets AD on checked valid replies; both reject altered signatures when checked. | — | Should Rust clear AD on unchecked CD replies under RFC 4035 §3.2.3? |
| S05-ECS-AD-REQUEST | In the [all-route comparison](exact-overlap-routes/README.md), validated DO=0/AD=0 replies have original AD set cold and clear warm; Rust keeps AD clear. On warm DO=0/AD=1 reads, original AD stays clear and Rust sets it. Both omit signatures for DO=0; DO-set checked controls set AD. The [held broad-first trials](broad-first-routes/README.md) repeat this contract with another scoped flight pending. The [two-view matrix](overlap-views/README.md) repeats the request contract over both upstream families and either view primed first. | — | Should validated replies honor request DO or AD consistently on cold and warm reads? |
| S05-ECS-CD-DIAGNOSTIC | Across the [12-position route matrix](checked-ecs-routes/README.md), altered-signature CD replies carry original EDE 0 and 6 versus Rust EDE 0 cold and none warm. Both checked failures carry EDE 0 and 6. The peer explicitly supplies EDE 0; Rust also retains it on the first valid checked reply. | — | Should an unchecked answer ever carry a bogus-validation diagnostic? |
| S05-ECS-VALIDATION-WORK | [CD/checked](checked-ecs-routes/README.md), [source-zero](source-zero-routes/README.md) and [overlap](exact-overlap-routes/README.md) trials distinguish answer selection from validation work. [Broad-first](broad-first-routes/README.md) ended at 9 Technitium versus 16 Rust exchanges. [Source/cap](special-source-cap-routes/README.md) totals matched despite 768 per-reply differences. [Two views](overlap-views/README.md) ended at 9 versus 32 with no new warm work, but used different answer partitions and two versus four leaf requests. Separate [opt-in reuse tests](OPERATIONAL-IMPROVEMENTS.md#implemented-s05-b-reuse) show sharing within eligible routes. | Measure load with reuse off and on, separating leaf requests from validation exchanges across CD, checked and ECS schedules. | Is the additional validation work justified by the required answer and trust isolation? |
| S05-ECS-V6-CAP-REPLY | The [all-route cap comparison](special-source-cap-routes/README.md) repeats the exact frozen IPv6 parent and extends it across all 12 positions and both validation settings. Original returns source/scope /56 and /128 cold, then /64 and /56 warm. Rust preserves /64 and /128 on all reads. Direct observers retain the /64 client, /56 key/network and /128 report separately, selecting the same warm object. | — | Should Rust preserve the client /64 and the reported /128 scope on both reads? |
| S05-ECS-ZERO-UPSTREAM | The [12-position chronology](source-zero-routes/README.md) verifies both client/ECS families and validation settings. Rust sends explicit family/source-zero ECS with no address bits; all original counterparts omit it. Ordinary prefixes and trust queries are checked separately. | — | Should explicit source zero reach the selected peer? |
| S05-ECS-ZERO-WARM | The [route chronology](source-zero-routes/README.md) verifies 384 paired replies and direct state across all 12 positions. With both entries retained, Rust selects covering `.20` and echoes source/scope /0; Technitium selects unscoped `.10` and omits ECS. Both have zero additional warm peer work. | — | Should a warm reply echo the client’s source-zero option? |
| S05-ECS-VIEW | The [576-process absent-peer-ECS matrix](absent-peer-ecs-views/README.md) covers all 12 native positions, both client/ECS families and validation settings with direct wire and cache state. Original warm replies expose private /32 or /128 scope; Rust reports zero and keeps both views separate through live reads and held refresh. Native state preserves absent provenance and distinct old/fresh source keys, selecting fresh data afterward. The [overlap matrix](overlap-views/README.md) separately retains six first-reply private host scopes with validation off; warm private markers persist across both upstream families. | — | Should absent peer ECS yield public scope zero while cache entries stay private to each view? |
| S05-ECS-VIEW-UPSTREAM | The [584-process view matrix](short-source-views/README.md) covers all 12 native positions, both client/ECS families and validation settings. Original forwarding groups omit public ECS in all 480 leaf requests. Rust sends only the declared public prefix, with no private host marker; live and expired reads retain separate view state. The [two-view overlap matrix](overlap-views/README.md) confirms omitted original versus public-only native disclosure across both upstream socket families. | — | Should genuine client ECS reach the selected peer while private view markers stay local? |
| S05-SHARE-STRICT | Eligible multi-target unsigned A lookups share work across name case and ID while preserving client and namespace boundaries. The [paired replay](ETCHDNS-FORWARDING.md#s05-sharing-001) covered timeouts, surviving callers and warm replies. A new [pinned-original EDNS-option observation](RESOLVER-MULTI-TARGET-SHARING.md#distinct-opaque-edns-options) saw one worker, omitted both distinct opaque options upstream and served the surviving caller. The full-daemon Rust regression preserves each option and keeps separate upstream work and answers. | Independent review of the intentional EDNS-option difference; original same-client policy-view and signed-request comparisons; MC/DC pairs for eligibility, private scope, signed requests and reply rebinding. | Keep mixed-case sharing while preserving each caller's question; should opaque client options stay outside the shared-work key even though the pinned original strips them? |
| S05-UDP-STALE-ID | A complete preceding-ID reply caused [Technitium](RESOLVER-UDP-LATE.md) to cache SERVFAIL for ten seconds with EDE 0 and 13. [Rust](resolver-udp-late-native-pair.json) waited for the matching A and served it warm without extra peer work. [Port-reuse trials](cache-default-48af38e9/README.md#s05-sharing-002) confirmed that a delayed reply from a completed transaction neither completed the new lookup nor displaced its warm answer. | — | Should Rust wait for the matching reply even though this suppresses the mismatch diagnostic? |
| S05-UDP-STALE-MALFORMED | [Technitium](RESOLVER-UDP-LATE.md) and [Rust](resolver-udp-late-native-pair.json) ignored three-byte and one-byte late packets, then cached and reused the correlated A. [Literal port reuse and warm selection](cache-default-48af38e9/README.md#s05-sharing-002) reproduced the [corrected behavior](cache-state/malformed-regression.json). | — | Should uncorrelated malformed bytes be ignored within the existing deadline? |
| S05-TC-INCOMPLETE | After a correlated incomplete TC reply, [Technitium](resolver-tc-incomplete-reference.json) retried over TCP with the same ID. The [corrected Rust pair](resolver-tc-incomplete-native-pair.json) matched cold UDP/TCP work, A TTL 60 and zero warm requests. Earlier Rust `e31eefa` returned SERVFAIL. The [cache observer](cache-state/tc_incomplete.json) confirmed TTL-60 publication and warm selection.  The [reconstructed unit pair](cache-state/README.md#reconstructed-incomplete-tc-regression) failed twice at TCP accept on the original source and passed twice after correction; wrong-ID controls passed on both. | Internal parse category and wider TCP/ECS controls. | Should the incomplete correlated reply trigger TCP fallback? |
| S05-VIEW-ATOMIC | [Rust](resolver-view-atomic-native-candidate-a.json) and its [repeat](resolver-view-atomic-native-candidate-b.json) replaced each view entry atomically and made zero warm requests in three schedules. [Technitium](RESOLVER-VIEW-ATOMIC-NATIVE.md) made `[1,1]`, `[0,1]` and `[1,1]`. The [observer pair](cache-state/view_atomic.json) confirmed both retained route entries and each warm selection in all three arrival schedules. | — | Should Rust keep atomic replacement despite the different warm traffic and retained state? |
| S05-PEER-BROADCAST | [Technitium](FORWARDING-PEER-BROADCAST.md) admitted and selected a limited-broadcast forwarder. Rust rejects 255.255.255.255 before readiness. | — | Should a broadcast destination prevent startup? |
| S05-SOURCE-ADMISSION | [Technitium](RESOLVER-SOURCE-SETTINGS.md) used `192.0.2.10` for unspecified, multicast and broadcast settings. After removal of `192.0.2.11` from loopback, the running process still sent from that address. Rust rejects invalid sources and fails an unavailable bind before sending. | Test restart and rebind separately to identify how Technitium selects the source. Compare IPv6 outbound binding, more address types and the equivalent Rust management request. | Should invalid or unavailable source bindings always fail explicitly? |
| S05-PROXY-WAITERS | The optional [trusted proxy limit](ROUTE-AND-CACHE-TRIALS.md) caps pending recursive requests per canonical client IP alongside the transport peer cap. | Two-client original comparison, cancellation and mixed TCP/UDP load. | Should excess recursive requests be dropped per proxied client? |
| S05-PEER-HEALTH | [Endpoint health](ROUTE-AND-CACHE-TRIALS.md) and [per-question backoff](ETCHDNS-FORWARDING.md#s05-failure-001-and-s05-forward-002) are opt-in. Technitium retried both peers after SERVFAIL. Rust saved one repeat send and the delayed peer answered when its sibling was silent. | Pinned timing after a confirmed post-send timeout, recovery and latency under load, and MC/DC for scheduling and failure recording. | Should either policy be enabled by default given the fallback delay and peer-work savings? |
| S05-DOT-REUSE | Rust [reuses authenticated DoT streams](DOT-CONNECTION-PROFILE.md#bounded-sequential-reuse) for sequential misses within the same namespace, endpoint, source and TLS identity, subject to idle and age limits. | Paired original connection counts, certificate rotation, mid-exchange disconnect races and dedicated-host load. | Are these limits and isolation boundaries sufficient for sequential DoT reuse? |
| S05-DOT-TRUST | Rust requires an explicit CA and partitions cached answers and in-flight work by TLS name and trust digest. [Technitium](RESOLVER-DOT.md#pinned-default-trust-source-check) uses `SslStream` with the target host and no custom validation callback. | Default trust-chain acceptance on a deployment host. | Should DoT require an explicit CA and separate entries by trust configuration? |
| S05-NEG-ADMISSION | [Technitium](RESOLVER-NEGATIVE-MALFORMED.md) cached unrelated SOA data and failed on a one-byte EDE. [Rust](resolver-negative-malformed-daemon-current-a.json) rejects the unrelated SOA and caches a covering denial for 20 seconds after stripping malformed EDE. [Historical cache observations](ADMISSION-CACHE-OBSERVATION-92A7F45.md) and the [eight-daemon replay](admission-cache-a7330b6f/report.json) confirm both paths. The [paired refresh](retry-and-soa/README.md#soa-ownership-during-refresh) retained stale A data on Rust after an unrelated denial. Technitium published NXDOMAIN for both owners. | Original single-cache replacement after retry, other routes and wider Q027 controls. | Should a covering SOA be mandatory and a malformed diagnostic be discarded independently? |
| S05-BLOCKED-EDE | [Technitium](encrypted-options/README.md) stored a BlockedCache record and returned codes 15 and 35 with the forwarding endpoint on both reads. Rust returns the supplied code 15 on the cold A answer and omits diagnostics on warm reuse. | Validation and local filtering controls. | Should the resolver suppress upstream attribution and treat this as an ordinary positive cache entry? |
| S05-POS-EDE-ADMISSION | With a one-byte EDE, [Technitium](RESOLVER-POSITIVE-EDE.md) cached SERVFAIL for ten seconds. [Rust](resolver-positive-ede-native-a.json) stripped the diagnostic and cached A for 30 seconds. [Historical cache observations](ADMISSION-CACHE-OBSERVATION-92A7F45.md) and the [eight-daemon replay](admission-cache-a7330b6f/report.json) cover publication and reuse. The [encrypted trials](encrypted-options/README.md) extend the comparison to six malformed sequences and three controls on DoT and HTTP/2. | Stale-state effects, validating routes and wider Q027 controls. | Should Rust serve the positive answer without malformed EDE while retaining valid EDE 15? |
| S05-STALE-REFERRAL | After an NS-only refresh, [Technitium](RESOLVER-STALE-REFERRAL.md) cached empty NOERROR. Rust served stale A with EDE 3 at TTL 10 then 9. The [observer](resolver-stale-referral-cache-a60e9b9.json) confirmed retention and [fresh replacement](resolver-stale-referral-recovery-a60e9b9.json) cleared retry in both deadline orders. | [Two scoped caches](RESOLVER-STALE-REFERRAL.md#downstream-cache-after-recovery) reproduced client-visible retention. Direct scoped publication inspection remains open. | Should Rust retain the stale A and retry state when a referral supplies neither an answer nor a covering SOA? |
| S05-STALE-SCOPE | Rust preserves [disjoint entries](resolver-ecs-stale-zero-ttl-daemon-candidate-a.json) and invalidates contradictory overlaps after a TTL-zero refresh. It [refetched `192.0.2.9`](resolver-stale-broad-fallback-native-current-a.json) after a broad refresh. For a changed CNAME, [Technitium](resolver-stale-cname-scope-reference.json) served `192.0.2.16`. [Rust](resolver-stale-cname-scope-native-post-fix-a.json) returned the zero-TTL chain before recovery to `192.0.2.99`. Both used `[1,2,1]` peer requests. [Broad-refresh](cache-state/stale_broad_fallback.json) and [changed-CNAME](cache-state/stale_cname_scope.json) snapshots confirmed removal before fresh publication. See the [original scope selection](cache-state/SOURCE-SELECTION.md) and [concurrent reruns](#earlier-comparisons). | — | Should overlapping stale data be invalidated even when that delays the changed CNAME answer? |
| S05-STALE-ZERO-DENIAL | The [UDP](signed-zero-denial/README.md) and [288-process encrypted comparisons](encrypted-zero-denial/README.md) cover both denials, ECS families and validation settings. Rust preserves TTL 0 and the caller prefix. The [unsigned UDP replay](integrated-forwarder-a7330b6f/README.md) confirmed removal of the covering entry across 16 publications. Technitium returns TTL 30, echoes the capped prefix and retains expired broad and negative records. Both refetch covered data and keep the disjoint answer warm. | — | Which of TTL 0, the client prefix and overlapping-entry invalidation should Rust retain? |
| S05-STALE-ZERO-DENIAL-DO | Across the [signed UDP and encrypted routes](encrypted-zero-denial/README.md#results), nonvalidating original peer requests clear DO while Rust sets it and retains supplied proofs. Validating routes set DO and AD on both servers. Including DNSKEY warm-up, nonvalidating processes make five requests each; validating processes make 12 original versus 27 Rust requests. | — | Does shared signature storage justify setting DO on nonvalidating refreshes? |
| S05-WAITER-CAP | The [native library replay](native-waiter-lifecycle-beb8f437/report.json) records limits 1/2/4/512, future cancellation and deadlines in 26 processes and 2,128 snapshots. The [original](original-waiter-lifecycle/README.md) reaches 513 attached callers. All 32 [caller-deadline replies](waiter-deadlines-df0cf46b/report.json) matched with a 6,000 ms worker. The [default-worker replay](waiter-retry-deadlines-228c44ed/report.json) matched all 56 paired replies across both late-EDNS orders and all caller transport pairings. The survivor succeeds and warm reads add no peer request. | Original capacity beyond 513; other caller/worker expiry and all-callers-expired retry; daemon socket cancellation; representative mixed TCP/UDP load and structural coverage. | Should Rust enforce a bounded waiter count under overload? |
| S05-INGRESS-PEER-CAP | Rust drops the seventeenth concurrent request from one source by default and allows a configured limit up to 128. Technitium admitted 51 tasks from one address in the one-worker trial. | — | Is the configurable default of 16 appropriate for high-concurrency sources? |
| S05-MULTI-CAP | Rust accepts up to 64 targets per route and rejects 65 before readiness. Technitium queried all 65 targets before the first reply. The candidate also encodes delayed targets in a 64-bit mask and caps active-work permits at 64; raising only the route limit is unsafe and would not restore 65 concurrent pre-reply sends. | Requalify current-source 64/65 boundaries, lower active budgets, competing clients and recovery. Obtain dedicated-host load evidence with an agreed margin, then review the long-term ceiling. | Should the route remain bounded at 64, or should the scheduler and concurrency budget be redesigned for larger routes? |
| S05-MULTI-STALE | Rust caches only the selected peer’s answer and partitions stale data by target set and unsigned query. Six schedules replayed. | Other schedules, exact-query cache partition and integrated comparison. | Should the selected answer and retry window be shared at route level? |
| S05-MULTI-EDE-REDACTION | Technitium disclosed peer addresses. Rust redacts them in generated diagnostics and preserves upstream EDE data and code order. | — | Should generated text hide peer addresses at the cost of diagnostic detail? |
| S05-MULTI-EDE-BOUND | Two 40,960-byte diagnostics caused [Technitium](RESOLVER-MULTI-EDE-BOUND.md) to overflow and its TCP client to time out. The [four-process Rust replay](multi-ede-cache-a7330b6f.json) returned a 41,136-byte SERVFAIL in every process. [Eight cache snapshots](RESOLVER-MULTI-EDE-BOUND.md#direct-explicit-peer-cache-state) showed zero retained entries or bytes and removal of the shared lookup. | — | Should Rust drop the oldest diagnostic to keep SERVFAIL encodable? |
| S05-MULTI-SHARE-STRICT | Rust shares eligible unsigned A requests with equivalent clamped EDNS payload sizes within one view and ordered target set. Two fresh pinned-original runs saw one worker and stripped two different opaque client EDNS options upstream. The source-bound Rust daemon regression preserves both options, sends two queries per peer and returns the option-specific answer to the surviving client. | Other EDNS shapes and route sets, original same-client policy-view and signed-request handling. | Keep opaque EDNS options in the Rust work key as an intentional compatibility difference; pending independent review. |
| S05-DOH-TRUST | Rust requires a CA and valid name, and partitions cached answers by URI, name and trust digest. [Technitium](RESOLVER-DOH.md#pinned-outbound-https-observation) uses `SocketsHttpHandler` without a custom certificate callback. | Default trust-chain acceptance on a deployment host and failure EDE comparison. | Should DoH require explicit trust and isolate cache and in-flight work by trust configuration? |
| S05-DOH-REUSE | [Same-peer sequential comparison](doh-reuse-original-comparison/README.md) at `aaf22e8c` measures original/default/reuse TLS counts of 1/4/2 across four cold names and two configured client groups. Two processes per mode match 48 parsed replies, with no warm POSTs and zero live peer TLS after shutdown. The original shares one session across the groups; Rust retains per-view separation. [Live lifecycle and write-boundary regressions](DOH-CONNECTION-PROFILE.md) cover candidate disconnect, reload, reset and recovery schedules. | [TLS 1.3 controls](DOH-CONNECTION-PROFILE.md#tls-13-resumption-and-native-pooled-route-recovery) cover explicit resumption/CA reload and native pooled default/conditional/named recovery. [Unpooled native schedules](DOH-CONNECTION-PROFILE.md#unpooled-native-reset-and-idle-close) add default/conditional/named reset and idle-close recovery with separate socket ownership. [UDP observer controls](DOH-CONNECTION-PROFILE.md#interrupted-udp-observations) correct independently reproduced EINTR failures; the original no-reply outcome remains unclassified. [TLS 1.2 schedules](DOH-CONNECTION-PROFILE.md#tls-12-stateful-and-stateless-resumption) add stateful IDs, stateless tickets, disabled controls and explicit resumed-session CA reload at `dd714f96`. All 960 DoH executions and 1,263 workspace tests pass. [Active upstream FIN](DOH-CONNECTION-PROFILE.md#active-tcp-fin-during-an-incomplete-response) adds 27 profiles at `89252587`, including one bounded native replay, no partial DATA admission and failure before deadlines. That gap, other active-close/write boundaries, broader unpooled lifecycle variants, ECS/cross-view and native trust variants, original reset/resumption counterparts, matched load and latency, current integrated S05 replay and independent review remain open. | Does per-view isolation justify two connections where the original shares one, and should reuse remain opt-in? |
| S05-EDNS-PADDING | [Opt-in padding](EDNS-PADDING.md) rounds eligible explicit DoT and DoH queries to 128-byte blocks within the advertised limit. Rust [strips unsolicited reply padding](encrypted-options/README.md#unsolicited-padding) before caching and delivery even when query padding is disabled. The [pinned padded-reply pair](encrypted-padding/README.md) now records unpadded cold/warm replies and retained A records over DoT/HTTP/2; the ordinary Rust regression passed twice. | — | Should upstream-only padding remain opt-in for these routes? |
| S05-DOH-BOOTSTRAP | Rust requires a concrete address before readiness to avoid recursive bootstrap. [Technitium](RESOLVER-DOH.md#hostname-only-loopback-control) resolved a hostname-only `localhost` route with one authenticated HTTP/2 request and a warm hit. | General hostname bootstrap and recursive-dependency behavior. | Should hostname-only routes require an explicit bootstrap IP? |
| S05-DOH-HTTP-ADMISSION | Technitium followed a redirect and accepted DNS under text/plain. Rust enforces the configured URI, DNS media type and body limit. | — | Should Rust reject redirects, non-DNS media types and oversized responses? |
| S05-DOH-AGE | Technitium kept TTL 60 with HTTP Age 30 or 70. Rust returned TTL 30 or 0 respectively and refetched after expiry. | — | Should HTTP Age reduce DNS TTL and prevent reuse when it exhausts the TTL? |
| S05-TLS-CERT-EDE | On certificate rejection Rust returns SERVFAIL with fixed EDE 23 for EDNS clients and omits OPT for other clients. It sends no DNS payload to the peer. | — | Should DoT and DoH omit endpoint exception text from client diagnostics? |
| S05-VAL-SIG-PROOF | Technitium and Rust [returned both RRSIGs](RESOLVER-VALIDATION.md#first-production-validation-boundary) with AD set after eight peer queries. The [Rust regression](../../crates/tdns-resolver/src/dnssec.rs#L818) also passed with synthetic proof states, rejecting a bogus A paired with a secure RRSIG before a CD reply. | — | Should contradictory proof states block even a CD answer? |
| S05-DS-CUT-EDE-GENERIC | On both pinned DS-cut cases, the original returned SERVFAIL with AD clear and EDE 9; the frozen, historical `a270ccb1`, and current `00567608` Rust handoffs returned EDE 6. The [comparison](denial-handoff/DS-CUT-ORIGINAL-COMPARISON.md) records original/Rust cold peer counts of 3/4 and 7/9, with quiet repeats. Generic `Failure::Bogus` carries no DS/DNSKEY-specific cause, so mapping every bogus result to EDE 9 could misstate the validation failure. The [Rust regression](../../crates/tdns-resolver/src/native/do_tests.rs#L39) pins EDE 6 for a generic case. | Complete independent DNSSEC review and close the remaining Q040 scope gaps. If emitting EDE 9 for a narrower case, first preserve and test typed DS/DNSKEY-mismatch provenance. | Retain EDE 6 for generic bogus failures; emit EDE 9 only for a typed, proven missing-DNSKEY or DS/DNSKEY-mismatch cause. Historical and current-source comparisons are verified; independent review and the remaining Q040 scope gaps stay open. |
| S05-NEGATIVE-SEMANTIC | On a contradictory signed NSEC denial, [Technitium](NEGATIVE-PROOF-REVIEW.md#signed-semantic-denial-controls) returned the first checked negative with AD and EDE 12. Rust returns SERVFAIL with AD clear and EDE 12, allowing CD inspection with EDE 6. [Both exact authority-integrated replays](do-signature/README.md#exact-signed-negative-schedules-with-local-authority) preserve the answer and peer-work assertions. | — | Should Rust reject the first checked denial despite the measured answer and peer-work differences? |
| S05-EDNS-RETRY-ID | [Rust](resolver-timeout-fallback-native-comparison.json) draws a new random upstream ID after EDNS timeout. Technitium reused its first ID. Both correlated the plain reply and recovered. The [default-worker matrix](waiter-retry-deadlines-228c44ed/report.json) records both real endpoints and IDs across all caller pairings and late-response orders, with matching client replies. | — | Should each retry draw an independent ID even though the values can coincide? |
| S05-EDNS-PLAIN-UNCACHED | In the [sequential DO pair with direct cache observations](plain-retry-cache/README.md), both servers return A/TTL 60 and use `[2,0]` peer queries for DO=0. For DO=1, Technitium reuses the plain answer and clears response DO; Rust preserves DO and refetches, using `[2,2]`. Rust retains only a signature-incomplete entry and selects it warm only for DO=0. [Native counters](retry-and-soa/README.md#plain-retry-misses) distinguish missing signature capability from expiry per caller. | — | Should plain data serve DO=0 while DO=1 preserves response DO and triggers another signature-capable fetch? |
| S05-EDNS-PLAIN-LATE | [Technitium](resolver-timeout-fallback-concurrent-reference.json) coalesced DO=0 and DO=1 calls and served `192.0.2.32` to both. The [updated harness](resolver-timeout-fallback-concurrent-8164c44.json) reproduced this. In the [Rust race test](FAILURE-CACHE-REVIEW.md#late-plain-retry-after-a-complete-answer), the late plain reply served its caller while the [one-slot cache](resolver-plain-late-cache-current-c362780.json) retained the signature-capable answer `192.0.2.31`. | Broader cache schedules and MC/DC for competing publications. | Should Rust keep separate lookups and preserve the complete entry despite extra peer work? |
| S05-CACHE-LIVE-EVICTION | Rust evicts at admission under bounded FIFO. [Technitium](CACHE-ADMISSION-REVIEW.md#pinned-full-live-cache-comparison) retained both names until [maintenance](CACHE-ADMISSION-REVIEW.md#pinned-maintenance-phase-follow-up). [Opt-in SIEVE](ETCHDNS-FORWARDING.md#s05-cache-admission-001) avoided 736 repeat hot queries in each paired trial. The [bounded scan](sieve-pressure-7d5d2f89/README.md) reduced all-visited lock time in isolated trials while preserving hot reuse. The [VM108 replay](../s15/vm108-cache-d91aae8d/README.md) measured RSS and churn under native mixed-TTL pressure. It did not compare SIEVE with FIFO. | [Byte accounting](CACHE-ADMISSION-REVIEW.md#byte-budget-boundary) against production memory, representative workloads, contended eviction latency, dedicated-host churn and warm latency, and MC/DC for reclamation. | Should eviction occur at admission and should SIEVE remain opt-in? |
| S05-SIGNED-AAAA-STALE | Direct AAAA matched in three [authority-integrated schedules](cache-state/README.md#signed-resolution-with-local-authority). For [CNAME-to-AAAA and MX](signed-original-90402015/README.md#outages-and-signed-answer-shapes) with live signatures, Technitium served the old generation after failure. Rust returned SERVFAIL, then served the recovered generation. | — | Is the validation work difference acceptable for the matching stale replies? |
| S05-STALE-RETRY-CONFIG | Rust accepts 10–300 seconds for `stale_retry_secs`. Technitium accepts 10–900. Both passed 10- and 15-second controls. Cold failure retention uses `failure_secs`. The advertised TTL can be set separately under `S05-STALE-REPLY-TTL`. | — | Should Rust cap the stale retry interval at 300 seconds under RFC 8767 and RFC 9520? |
| S05-STALE-SIGNATURE-EXPIRY | [Technitium](resolver-signed-stale-expiry-reference.json) served expired signed A with AD during a held refresh. At [signature expiry](signed-original-90402015/README.md#outages-and-signed-answer-shapes) it retained AD on A, AAAA, NSEC and NSEC3. Rust withheld all four and [waited for fresh signed A](cache-state/README.md#signed-resolution-with-local-authority) in the integrated pair. | — | Should Rust wait for a valid signature even when the original serves stale data immediately? |
| S05-STALE-ZERO-TTL | Technitium returned the new A with TTL 30 and retained stale state. Rust returned TTL 0 and refetched on the next read in [unscoped](resolver-stale-zero-ttl-daemon-current-a.json) and [scoped](resolver-ecs-stale-zero-ttl-daemon-candidate-a.json) trials. The [disjoint scope](CACHE-ADMISSION-REVIEW.md#pinned-disjoint-ecs-ttl-zero-refresh) stayed warm. [Unscoped](cache-state/stale_zero_ttl.json) and [disjoint-scope](cache-state/ecs_stale_zero_ttl.json) observers confirmed removal and refetch. | — | Should Rust preserve TTL 0 and invalidate old stale data under RFC 8767? |
| S05-NATIVE-DOT-ECS | Both servers sent one capped /24 query in the [DoT comparison](RESOLVER-DOT-ECS-CANDIDATE.md) at `e432bb2`. Rust echoed /32 cold and warm and set upstream DO. Technitium echoed /32 only when warm and cleared DO. | — | Should DoT preserve the cold client prefix under RFC 7871 §7.2 and set DO on a nonvalidating route? |
| S05-NATIVE-DOH-ECS | Rust preserves the caller’s cold ECS prefix and sets upstream DO. The [signed DoH comparison](RESOLVER-DOT-ECS-CANDIDATE.md#capped-ecs-over-http2) and [source/cap matrix](special-source-cap-routes/README.md) cover both ECS families and validation settings. The [384-process IPv6 denial campaign](ipv6-encrypted-zero-denial/README.md) repeats default, conditional and named DoH2/DoT routes with authenticated proofs, direct cache state and live competing-route controls. The [two-view overlap campaign](overlap-views/README.md) supplies positive IPv6 view selection. | — | Should DoH preserve the cold client prefix and set upstream DO under the same policy as DoT? |
| S05-NATIVE-TLS-HYBRID | Rust permits [opt-in hybrid TLS](NATIVE-TLS-HYBRID-CANDIDATE.md) on native DoT and DoH default, conditional, named and ECS routes. Tests reproduced the earlier startup rejection and checked negotiation, certificate failure, source binding and fallback. | Pinned Technitium hybrid behavior, platform qualification and structural coverage. | Should the hybrid requirement apply to all these native routes when enabled? |
| S05-DNSKEY-RRSIG-TRUST | Rust requires a valid DNSKEY RRset signature after DS authentication. The [corrected replay](PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md) passed 26 workloads twice after reproducing expired-signature acceptance. [Independent vectors](PQ-DNSSEC-EXTERNAL-VECTOR-C6E631A.md) and [dual chains](PQ-DNSSEC-DUAL-CHAIN-63F278F.md) extend coverage. The [positive original comparison](pinned-pq-positive/README.md) observes unsupported algorithm 18: Insecure A, Secure DS and no child-DNSKEY query; it cannot establish original validation of a bad PQ DNSKEY signature. | — | Should every supported algorithm require a valid DNSKEY RRset signature after DS authentication? |
| S05-DUAL-RRSIG-ADMISSION | The [corrected mixed-chain replay](PQ-DNSSEC-DUAL-CHAIN-63F278F.md) passed 32 workloads twice. [PowerDNS serving BIND zones](PQ-DNSSEC-POWERDNS-AUTHORITY.md) and the [repeat](pq-dnssec-powerdns-authority-a7330b6.json) accepted a valid classical signature alongside an invalid PQ signature under ordinary policy; strict policy rejected it. The [positive original comparison](pinned-pq-positive/README.md) retained both valid signatures, with original mixed-DS AD clear cold and set warm; PQ-only DS stayed Insecure. With an [invalid Ed25519 spare](signed-original-90402015/README.md#denial-proofs-and-peer-work), Technitium set AD only on repeat and Rust on both reads. | Rollover with divergent policy verdicts and original mixed-algorithm invalid-sibling and signature-lifetime controls. | When may one valid signature suffice, and how should authenticated DS records constrain downgrade? |
| S05-ANCHOR-DNSKEY-RRSET | Rust authenticates the DNSKEY RRset with the [configured KSK](PQ-DNSSEC-BIND-RESOLVER-CANDIDATE.md) before seeking parent DS for its ZSK. [BIND parent-DS trials](pq-dnssec-bind-live-parent-ds-68700e9.json) and [PowerDNS online and presigned zones](pq-dnssec-powerdns-authority-a7330b6.json) cover complementary trust paths. The [original positive baseline](pinned-pq-positive/README.md) uses a root anchor and observes unsupported PQ delegations. | Pinned-original named-child-anchor comparison and named-anchor transitions beyond tested parent-DS schedules. | Should the named KSK authenticate sibling keys before a parent lookup? |
| S05-MTL-ALGORITHM-19 | Rust implements [draft-07 algorithm 19](PQ-DNSSEC-MTL-CANDIDATE.md) separately from 18 and treats mismatched DS as Bogus. The [fork comparison](PQ-DNSSEC-MTL-CANDIDATE.md#live-verisign-fork-comparison), [ZSK](pq-dnssec-mtl-rollover-a7330b6.json) and [KSK/parent-DS](pq-dnssec-mtl-ksk-a7330b6.json) replays cover validation, retirement and recovery. The [original positive baseline](pinned-pq-positive/README.md) returns Insecure A, Secure DS and EDE 1 without a child-DNSKEY query; Rust validates the same independently checked fixture. | Original mismatched-DS and rollover comparisons; MC/DC. | Should the draft-07 validator and its mismatched-DS classification be accepted within the tested scope? |
| S05-MTL-LADDER-CONTEXT | Rust limits ladder reuse to one validating context and resolves response ladders before grouping RRsets. [Independent wire controls](PQ-DNSSEC-MTL-CANDIDATE.md#regression-scope) reproduced the earlier false Bogus result and passed after correction. | Lifecycle and load bounds, structural coverage and integrated replay of the context controls. | Are these context boundaries sufficient for ladder reuse? |
| S05-SIGNED-ALIAS-DENIAL | Rust authenticates the alias chain and checks denial at its terminal name. The [same-zone correction](PQ-DNSSEC-POWERDNS-RECURSOR.md) held in the [PowerDNS replay](pq-dnssec-powerdns-recursor-a7330b6.json). The [cross-zone run](pq-dnssec-cross-zone-a7330b6-a.json) and [repeat](pq-dnssec-cross-zone-a7330b6-b.json) matched 120 replies in total. | Invalid cross-zone proofs, policy transitions, pinned Technitium comparison and MC/DC. | Should denial proof selection follow the authenticated terminal name across zone boundaries? |
| S05-CHILD-ROLLOVER-SIG | Rust keeps secure data and matching verified signatures during ZSK overlap. The [five-phase replay](PQ-DNSSEC-MTL-CANDIDATE.md#live-zsk-rollover) and [integrated repeat](pq-dnssec-mtl-rollover-a7330b6.json) covered retired-key rejection and recovery. | Pinned Technitium comparison and MC/DC. | Which verified signatures should survive overlap and retirement? |
| S05-MTL-LADDER-RENDER | Rust caches full proofs and emits each identical authenticated ladder once per response in wire order. The [denial reply](PQ-DNSSEC-MTL-CANDIDATE.md#response-local-ladder-deduplication) shrank by 2,524 bytes. The [fork replay](pq-dnssec-mtl-forks-a7330b6.json) verified 60 direct and 24 downstream replies. | Downstream validation across key rollover, pinned Technitium comparison and MC/DC. | Should Rust deduplicate identical ladders on the wire while retaining full cached proofs? |
| S05-PQ-REQUIRE-ADVERTISED | Strict advertised-PQ validation is opt-in. The [named-anchor controls](PQ-DNSSEC-POLICY-CANDIDATE.md#isolated-named-trust-anchors), [55-scenario policy suite](pq-dnssec-policy-a7330b6.json) and [DS reuse replay](PQ-DNSSEC-DS-SIGNAL-999407E.md) cover the policy split. [Mixed-view rollover](PQ-DNSSEC-BIND-KSK-VIEWS-921E83B.md) exercised both priming orders. | Rollover with divergent verdicts, mixed-zone denial and alias policy transitions, pinned Technitium evidence and MC/DC. | Should strict views require an advertised PQ path while ordinary views accept any valid signature? |
| S05-DNSKEY-REUSE | Across [322 denial replies](signed-original-90402015/README.md#denial-proofs-and-peer-work), Technitium sent 444 DNSKEY requests and Rust 434. Different verdicts and fallback work prevent attributing the difference to reuse. [BIND trials](S05-DNSKEY-REUSE-48BBEC4.md) matched 360 typed replies against earlier Rust. | Verify structural coverage for response-local reuse and fallback. | Should response-local DNSKEY reuse be accepted within the tested TTL, signature and size limits? |
| S05-SHARING-WAITER-MARGIN | Rust reserves a bounded response window for eligible unsigned-A waiters; process, multi-target, one-second admission and encrypted-sharing regressions pass. | The pinned input schedules a 1,000 ms timeout but does not measure EDE completion or the listener deadline. Compare response timing, cancellation, worker lifetime, cleanup, and the 250 ms cap against fresh original observations. | Should Rust reserve time to return the waiter-timeout EDE before transport expiry? |

<details>
<summary>Earlier comparisons and supporting captures</summary>

The `f81a7e3` daemon covered [admission](resolver-admission-cache-f81a7e3.json),
[recovery](resolver-stale-referral-recovery-f81a7e3.json), [iterative ECS](resolver-iterative-unsolicited-ecs-native-f81a7e3-pair.json),
[PowerDNS](pq-dnssec-powerdns-authority-f81a7e3.json), [MTL forks](pq-dnssec-mtl-forks-f81a7e3.json),
[ZSK](pq-dnssec-mtl-rollover-f81a7e3.json) and [KSK](pq-dnssec-mtl-ksk-f81a7e3.json) rollover.
The [peer update](ETCHDNS-FORWARDING.md#reproduction-and-review) at `726bd27` covered
[algorithms](pq-dnssec-algorithms-726bd27.json) and [policy](pq-dnssec-policy-726bd27.json).
Earlier evidence includes the [`023c40b` policy suite](pq-dnssec-policy-023c40b.json),
[BIND parent DS](PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md), [stale reads](RESOLVER-STALE-REFERRAL.md#cache-state-during-stale-reads-at-a5b48f8)
and the [`bee5a1e` denial replay](RESOLVER-STALE-ZERO-DENIAL.md#integrated-replay-at-bee5a1e)
with [cache observations](resolver-ecs-zero-denial-native-current-bee5a1e/cache.json).

The [`6cf6a41` integration](INTEGRATION-2026-12-18-6CF6A41.md) passed 529 default
and 534 DNSCrypt-enabled tests. Its manifest records the failed helper setup and
corrected reruns. The [`8e0773d` run](INTEGRATION-2026-12-18-8E0773D.md) failed
the DNSSEC matrix while separate signed-negative and iterative ECS checks passed.
The [`1dae11e` refresh](NATIVE-TLS-AND-S05-REFRESH-1DAE11E.md) records the later
source bindings. Earlier `c0f66df` observations remain scoped to those binaries.

- **Private and special-use ECS.** [Private UDP run A](resolver-ecs-private-daemon-candidate-a.json) and [run B](resolver-ecs-private-daemon-candidate-b.json) agreed with the [earlier run](resolver-ecs-private-daemon-candidate.json).
  These runs also cover TEST-NET. The [Benchmarking run](resolver-ecs-benchmark-source-native-candidate-a.json) and [repeat](resolver-ecs-benchmark-source-native-candidate-b.json) used identical answers.
  The [source-dependent Rust repeat](resolver-ecs-benchmark-distinct-native-b.json) confirmed `192.0.2.84` for the third client.
- **Unsolicited ECS.** The pinned [UDP](resolver-ecs-unsolicited-reference.json), [TCP](resolver-ecs-unsolicited-tcp-reference.json), [DoT](resolver-ecs-unsolicited-dot-reference.json), [DoH/2](resolver-ecs-unsolicited-doh2-reference.json) and [DoQ](resolver-ecs-unsolicited-doq-reference.json)
  captures served a warm answer to a different client. The [mixed-peer](resolver-ecs-unsolicited-multi-reference.json) and [all-invalid](resolver-ecs-unsolicited-multi-all-invalid-reference.json)
  cases also served it warm, although direct core lookups found no entry.
  [Iterative Rust A](resolver-iterative-unsolicited-ecs-candidate-a.json) and [B](resolver-iterative-unsolicited-ecs-candidate-b.json) returned SERVFAIL in both validation modes.
- **Negative answers and diagnostics.** The CNAME [first run](resolver-cname-negative-native-corrected-a.json) and [repeat](resolver-cname-negative-native-corrected-b.json) preserve the corrected SOA TTL.
  Earlier wire observations cover malformed negative replies ([first](resolver-negative-malformed-daemon-current-pre-scope-a.json), [repeat](resolver-negative-malformed-daemon-current-b.json))
  and positive EDE ([first](resolver-positive-ede-native-pre-scope-a.json), [repeat](resolver-positive-ede-native-b.json)).
- **UDP and TCP.** The [late-UDP review](RESOLVER-UDP-LATE.md) distinguishes complete wrong-ID replies from short packets.
  The [TCP fallback comparison](RESOLVER-TCP-FALLBACK.md) links the [first Rust run](resolver-tc-incomplete-native-a.json) and [repeat](resolver-tc-incomplete-native-b.json).
- **Stale referrals.** [Rust A](resolver-stale-referral-daemon-current-e61150d-a.json), [B](resolver-stale-referral-daemon-current-e61150d-b.json) and the [publication observer](resolver-stale-referral-cache-e61150d.json) at `e61150d` recorded
  retained stale data and active retry. The [`37ae958` replay](Q027-OBSERVERS-37AE958.md) covered both deadline orders.
- **Scoped refresh.** After a [broad TTL-zero refresh](RESOLVER-STALE-BROAD-FALLBACK.md), [earlier Rust](resolver-stale-broad-fallback-native-prefix-a.json) served `192.0.2.1`.
  The changed-CNAME [pre-fix A](resolver-stale-cname-scope-native-pre-fix-a.json) and [B](resolver-stale-cname-scope-native-pre-fix-b.json) served `192.0.2.16` before the held peer replied.
  The [corrected repeat](resolver-stale-cname-scope-native-post-fix-b.json) returned `192.0.2.99` with TTL 60. The [zero-denial pair](resolver-ecs-zero-denial-native-current-bee5a1e/comparison.json) covers NXDOMAIN and NODATA.
  Positive TTL-zero repeats cover [unscoped](resolver-stale-zero-ttl-daemon-current-b.json) and [disjoint scoped](resolver-ecs-stale-zero-ttl-daemon-candidate-b.json) answers.

</details>


## Active FIN diagnostic finding

The [paired explicit-route comparison](doh-fin-comparison-74dd6c9e/README.md)
freezes four originals before eight candidate captures at `74dd6c9e`.
At that revision, `S05-FORWARD-003` / Q033 had a diagnostic difference: the
original returns EDE 0 (content-copy exception) and EDE 13 (held question) on
FIN during an incomplete HTTP body; both Rust modes omit EDE. Answer, upstream
work, cache and shutdown ownership assertions pass separately. This finding
also supports `S05-FAILURE-001`; it is not part of the existing sequential
`S05-DOH-REUSE` connection-count exception. At that point, diagnostics, a production
fix and regression, candidate comparison and independent review remained open.
Native-route FIN, reset and trust original counterparts are still missing.


### Correction at `d6285f09`

The [new paired cohort](doh-fin-comparison-d6285f09/README.md) matches the same
four frozen original records in eight new candidate processes. EDE 0/13 now
matches exactly, and the comparator reports zero diagnostic differences.
Pinned failing regressions at `4b6030c2` and corrected results at `d6285f09`
are linked in [qualification](doh-body-diagnostics-d6285f09.json). This corrects
the measured explicit-route omission; it does not approve the independent
`S05-DOH-REUSE` connection-count exception. Native-route diagnostic regressions
pass, but their original counterparts, H1/reset/trust original counterparts,
independent review, MC/DC and slice acceptance remain open. Q033 remains open.


## Native default FIN findings at `ca372bd6`

The [paired native default cohort](native-doh-fin-ca372bd6/README.md) compares
four fresh original processes with eight Rust native processes, after freezing
the original observations. All 84 client replies and EDE diagnostics match.
The original global HTTPS forwarder is measured separately from Advanced
Forwarding. This narrows the original native FIN gap to conditional/named routes.

Upstream findings remain open under `S05-FORWARD-003` / Q033 revision 34:

- Technitium clears DO; both Rust native modes set it. This joins the existing
  native upstream DO-bit review; reply equality grants no exception approval.
- Unpooled Hickory sends five POSTs and receives two FIN commands per run,
  compared with four POSTs and one FIN for Technitium and managed Rust. It
  replays the interrupted question once on a new session.
- Unpooled Hickory sends `peer.lab.example.com` as HTTP authority, omitting
  the explicit non-default `:8854` port observed in the other two modes.

These are observed findings, not approved intentional deviations. Retain the
captured source and failing behavior for corrections and fresh paired replay.
H1/reset/trust original counterparts, other write/close boundaries, matched
load, MC/DC and independent review remain open.
