# S05 compatibility deviation adjudication queue

All S05 deviations await independent review. **None have been approved.**
The [deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
maps each ID to its case, pinned Technitium observation or evidence gap, intended
Rust behavior, implementation, regressions and review status.

The queue has **89 entries: 41 with no additional row-specific evidence listed
and 48 with row-specific evidence gaps**. These counts describe the recorded
campaigns, not approval readiness. An em dash in Remaining evidence means no
additional measurement is listed for that row; the [common requirements](#common-requirements-before-a-decision)
still apply. It does not mean measured zero activity or completed acceptance.

## Current-source freshness

The [accounting refresh](ACCOUNTING-REFRESH.md) repeated these nine campaigns
against the runtime through `d217494f`. Validation reuse and adaptive forwarding
changed the runtime again. Those measurements remain tied to their producers.

Candidate `c15174e8` changes ordinary NSEC3 denial conclusions, DS opt-out proof
requirements, DNAME denial classification and interval validation. The
[correction record](RFC8198-IMPLEMENTATION-CORRECTIONS.md) lists passing
functional checks and explicit pinned-original gaps. Earlier campaigns do not
qualify those changed paths; integrated signed comparisons and independent
review remain open.

The nine campaigns below were qualified against the runtime published at
`9ccb37ea`. S05-A changes resolver sources and **reopens their current-source
qualification**. They remain preserved baseline evidence, with their original
assertions and limitations. The default verifiers intentionally reject changed
runtime inputs. Fresh native admission/counter tests do not replace these
comparisons, signed integration, literal source-port reuse or measured coverage.
The [material-improvement ledger](OPERATIONAL-IMPROVEMENTS.md) records the
implementation and the remaining work.

| Campaign | Producer revision | Observations | Scope |
| --- | --- | --- | --- |
| [Native library lifecycle](native-waiter-lifecycle-client-admission-refresh/README.md) | `1c88bd37` | 26 fresh processes; 2,128 snapshots | Current library limits, future cancellation and deadlines; no encrypted quota or physical ingress claim. |
| [Paired caller deadlines](waiter-deadlines-admission-refresh/README.md) | `9dc5d471` | 32 processes; 104 replies | Four UDP/TCP caller pairings; 6,000 ms worker. |
| [Default-worker retry deadlines](waiter-retry-deadlines-admission-refresh/README.md) | `8f9330b9`, native builds at `9dc5d471` | 56 processes; 176 replies | Four caller pairings, 4,000 ms default worker and both late-EDNS orders. |
| [DoQ private views](doq-views-admission-refresh/README.md) | `8f9330b9`, stock build at `9dc5d471` | Eight daemons; 56 replies | Seven original steps; default and opt-in reuse; two views. |
| [Native cache maintenance](cache-maintenance-admission-refresh/README.md) | `8f9330b9`, daemon at `9dc5d471`, library at `1c88bd37` | Two daemons; six library processes | Original pressure replies, co-hosted local authority and separate eviction assertions. |
| [Native routing and referrals](../s06/native-integration-admission-refresh/README.md) | `8f9330b9`, stock build at `9dc5d471` | 38 daemons; 450 client observations | Native precedence/impact and bound/unbound referrals; known differences kept separate. |
| [Legacy forwarding index](forwarding-index-current/README.md) | `b34d9a0c`, verification at `decd26ab` | 24 worker processes; 102 Rust daemons; 480 selector observations or 769 client exchanges per pass | Pinned original, current index and exact prior scanner; physical UDP with validation off; no TLS/DNSSEC or performance credit. |
| [Native cache admission](admission-cache-current/README.md) | `939b4683`, builds at `6733d6ad` | Eight daemons; 48 client replies; 24 cache snapshots | Positive/negative SOA/EDE admission and warm selection over UDP with validation off; original differences remain separate. |
| [Native cache-state schedules](cache-state-current/README.md) | `3c390ff5`, stock at `6733d6ad` | 13 schedules; 52 trials; 72 daemons; 108 snapshots | ECS/view selection, alias denials, UDP/TCP fallback and stale replacement; signed integration and source-port reuse remain separate. |

At the preserved baseline all nine default verifiers passed their reports with mandatory
current-runtime checks. They require fresh captures for the changed resolver. Historical reports remain immutable within their
recorded scope. The [stock-build correction](STOCK-BUILD-ISOLATION.md) records a
rejected cache-contaminated attempt and the complete corrected paired replay.
Dependent reports bind exact committed build parents and separate fresh controls.

The waiter campaigns exercise UDP peers and library APIs. DoQ view results
cover default pool settings; idle/age, capacity and cancellation retain separate
obligations. Cache-maintenance library state assertions remain separate from
daemon packet observations.
The S03 [multi-interface UDP replay](../s03/multi-interface-udp/README.md) and
[HTTP-Age socket tests](../s03/POOL-LIFECYCLE.md#native-route-configuration)
likewise supply only their stated scope.

The [integrated forwarder refresh](integrated-forwarder-9a58c9bb/README.md)
repeated the [explicit schedules](ETCHDNS-FORWARDING.md#release-replay-at-056dcffc),
scoped TTL-zero denials and signed ECS selection on the S05-A runtime.
The two signed integration runs matched all 109 ordered results each and
checked 94 co-hosted authority answers. The current forwarder check passes.
The [refreshed S03 inventory and profiles](../s03/current-refresh-4ca5ab89/README.md) also pass. Other affected
comparisons and measured structural coverage still require fresh runs. These
common gaps also apply to affected rows with an em dash in Remaining evidence;
none of the 41 rows is thereby ready for approval.

The [S03 validation](../s03/VALIDATION-2026-12-24.md) records workspace and scoped
checker results, including current-source rejection controls. The
[admission-option follow-up](../s03/client-admission-cli/README.md) adds four
source-matched candidate condition pairs and raw-profile verification. Accepted
pair credit remains zero. The [historical-checker qualification](../s03/EVIDENCE-QUALIFICATION.md)
repairs the earlier discovery failures while retaining all 28 changed-runtime
rejection controls. The later [mapping supplement](../s03/current-refresh-1773846f/MAPPING-DISPOSITIONS.md)
explains four duplicate names while retaining physical-copy attribution gaps
and 120 counterless functions. Its recorded complete reference suite passes
1,151 tests. The [listener socket campaign](../s03/listener-socket-pairs/README.md)
at `68fc6dbc` adds four S03/S04 candidate pairs with 12 reconstructed
profiles and 12 ordinary controls. The [later verification](../s03/VALIDATION-2026-12-24.md)
passed 1,166 checker tests. The candidates await independent review. Missing S05/S06 comparisons and complete current-build MC/DC
evidence remain open.

### Forwarding-index comparison status

The [new comparison campaign](forwarding-index-current/README.md) targets
`S05-FORWARD-001` / Q033 against the pinned original and the prior Rust linear
scanner within the current daemon. Its physical layer uses UDP and
nonvalidating targets; mixed transport/validation descriptors provide no TLS
or DNSSEC execution credit.

The [source-bound report](forwarding-index-current/report.json) records two
original parent controls, ten original selector processes and two original
769-exchange daemon matrices. Index and prior-scan selectors each match all
480 original observations in both passes. Six index/prior-scan/observer daemon
runs match the original client bytes, selected physical peers and cold/warm
work. The observer separately checks live route fields. Fourteen internal
original cache callbacks per pass remain explicit; Rust observations are
unmeasured, not zero.

Raw audits cover copied executables, exact overlays, compiler streams,
namespace/process identities, configurations and observer logs. The root-query
decoder and an incorrectly borrowed native-resolver DO contract were corrected
before qualification; this explicit-peer workload preserves DO=0 in every
original and Rust peer query. Failed attempts remain retained. This closes the
scoped original/index/prior-scan comparison gap, while broader integrated
evidence, reload/load qualification and independent acceptance remain open.

## Evidence by tested revision

The [S05/S06 handoff](../../technitiumdns-rs/Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff)
records the integrated daemon at `68700e9`; later targeted campaigns supplement
that run. Each result applies to the build and schedule in its report.
Integrated S05/S06 acceptance remains open.

- **Q025/Q026, caller capacity and deadlines.** The [current native library matrix](native-waiter-lifecycle-client-admission-refresh/README.md)
  records attachment, limits 1/2/4/512, future cancellation and deadlines.
  [Original continuations](original-waiter-lifecycle/README.md) prove attachment
  through 513 callers. The [6,000 ms worker replay](waiter-deadlines-admission-refresh/README.md)
  preserves shared work after the first caller expires across all four UDP/TCP
  caller pairings. The [default-worker replay](waiter-retry-deadlines-admission-refresh/README.md)
  adds 48 deadline trials and eight controls with 2,000 ms callers and the
  actual 4,000 ms native worker default. Both late-EDNS response orders preserve
  the survivor and warm `.73` answer; all 56 original/stock paired replies match
  byte-for-byte on the current source manifest. Original capacity beyond 513,
  other expiry schedules, daemon socket cancellation,
  representative load and structural coverage remain open.
- **Q027, stale answers.** The [admission checks](resolver-admission-cache-68700e9.json)
  covered positive and negative cache entries at that revision. The
  [current admission refresh](admission-cache-current/README.md) repeats all
  eight daemons, 48 client outcomes and 24 publication/read snapshots, with
  identical typed wire results and unchanged original differences. Stale-state
  extensions and other routes remain open. At `b270ae2`, Rust retained
  stale A after an incomplete referral and [cleared retry on replacement](resolver-stale-referral-recovery-b270ae2.json)
  in both deadline orders. Technitium returned empty NOERROR on referral.
- **Q033, forwarding.** The [DoQ snapshot](doq-views-admission-refresh/README.md)
  matches 56 replies in eight daemons. The [native routing/referral snapshot](../s06/native-integration-admission-refresh/README.md)
  repeats 80 cold/warm routing pairs per pass and both referral profiles.
  The six stricter forwarding refusals and two unbound child referrals are
  tracked as pending `S06-FWD-RECURSION-PERMISSION` and
  `S06-EXPLICIT-DELEGATION-BINDING` decisions. These native results do not qualify
  the separate [legacy forwarding index](FORWARDING-INDEX.md). Its
  [original-first campaign](#forwarding-index-comparison-status) now qualifies
  the scoped selector and UDP daemon comparison. Independent
  compatibility review and broader integrated acceptance also remain open.
- **Q043, ECS.** [Six signed DoT and DoH/2 schedules](../../technitiumdns-rs/Technitium-Rust-DNS-Checks.md#q043--ecs-cache-scope-selection)
  covered overlap, expiry, exact sources and zero caps across 512 stock and
  instrumented replies and 256 cache selections. [TTL-zero denials](RESOLVER-STALE-ZERO-DENIAL.md#integrated-replay-at-68700e9)
  covered unsigned UDP. The [signed scoped follow-up](signed-zero-denial/README.md)
  repeats both denial types and ECS families with validation off/on. Other route
  and view combinations remain open.
  The [encrypted extension](encrypted-zero-denial/README.md) adds default,
  conditional and named DoT/DoH2 routes with live default/rule controls.
  The [IPv6 encrypted denial extension](ipv6-encrypted-zero-denial/README.md) adds 384 processes, fresh matching originals, independent proofs and physical socket/route observations.
  The [CD/checked route matrix](checked-ecs-routes/README.md) repeats the six-query
  valid/altered-signature schedule across all 12 supported positions in both
  ECS families, with direct cache state and separate original parent controls.
  The [shorter-source socket matrix](short-source-routes/README.md) adds both
  client families and validation settings at all 12 positions, with 584
  processes and direct narrow-object selection. The [outside-expiry matrix](expired-short-source/README.md)
  adds retained stale state and held-peer exclusion across those routes.
  The [inside-expiry matrix](expired-inside-source/README.md) records 298
  processes: Rust serves stale narrow data with EDE 3 during refresh; the
  original waits for fresh global data. Both finish warm on the fresh answer.
  The [view matrix](short-source-views/README.md) adds live and expired
  alternating-view reads at all 12 positions, with 584 processes and direct
  private-state, public-disclosure and refresh-isolation observations.
  The [absent-peer-ECS extension](absent-peer-ecs-views/README.md) adds 576
  processes, direct absent-option proof and zero public scope across those
  views and routes, with matched original common-input controls.
  The [source-zero chronology](source-zero-routes/README.md) adds 290
  processes across all 12 positions, both client/ECS families and validation
  settings. It measures upstream /0 disclosure, two retained entry classes
  and the original unscoped versus native covering warm selection.
  The [source-zero view lifecycle](source-zero-views/README.md) adds 2,344 processes, direct zero/covering selection, independent expiry and exact index/byte release across both views and physical upstream families.
  The [broad-expiry comparison](broad-expiry-routes/README.md) adds 290
  processes at the same route positions. Rust selects the live narrow entry
  and reclaims the expired broad entry, index and byte charge; the original
  fetches a fresh global answer despite retaining the live narrow one.
  The [combined source/cap campaign](special-source-cap-routes/README.md)
  adds 4,036 processes: 26 source classes and both capped-echo profiles on
  the same route, validation and raw-audit foundation. The [two-view overlap campaign](overlap-views/README.md) adds 2,320 processes, both upstream socket families, DO forms, direct selection and bound per-view route controls.
- **Q044, DNSSEC.** The [42-workload algorithm suite](pq-dnssec-algorithms-68700e9.json)
  and [55-scenario policy suite](pq-dnssec-policy-68700e9.json) each passed twice.
  The [positive original comparison](pinned-pq-positive/README.md) adds 36
  trials with independent fixture verification. Original PQ-only paths were
  Insecure; Rust validated them. Original mixed-DS cold AD was clear, then set
  warm. Negative, anchor and rollover comparisons remain separate.
  [Interoperability results](../../technitiumdns-rs/Technitium-Rust-PQ-DNSSEC.md#current-status)
  cover BIND, PowerDNS and algorithm-19 rollover. Invalid cross-zone proofs
  and rollovers with divergent policy verdicts still need coverage.

The [synergy assessment](EVIDENCE-SYNERGIES.md) identifies shared ECS, caller/session,
signed-data, resource-cost and coverage campaigns. The six runtime refreshes
and forwarding comparison reuse qualified builds while retaining separate
observations. For further work:

1. Reuse the qualified daemon and library parents while their source manifest
   remains current. Bind each new report to its exact committed parents.
2. Share controlled peer events and caller/task/cache observers across new
   cancellation, saturation and session-race schedules. Each row still needs its
   own original comparison and candidate result.
3. Agree Q042 service limits and a workload profile before resource-cost
   qualification. Keep measured decision coverage in separately instrumented
   builds, tied to actual current-source condition occurrences.

Shared setup reduces duplicate work; it does not close unexecuted schedules,
transfer coverage or supply independent review.

The [cache and authority-integrated follow-up](cache-state/README.md) records
13 stock/observer schedules, literal UDP port reuse and the reconstructed malformed-packet regression.
These observations close the stated cache gaps. The
[DO/signature and exact signed-negative follow-up](do-signature/README.md)
resolves the omitted original DO field and repeats the semantic-denial
schedules beside live authority. Other matrix and qualification requirements
remain open.

The [current cache-state refresh](cache-state-current/README.md) repeats the
13 schedules on the current runtime with 72 daemons and 108 direct snapshots.
It preserves their comparison scope. Literal source-port reuse and the signed
authority-integrated runs have separate source bindings and still require their
own current qualification.

The [S05 material-improvement ledger](OPERATIONAL-IMPROVEMENTS.md) tracks the
eight requested changes and S05-A through S05-E verification. This preserved
baseline precedes runtime implementation; subsequent code changes reopen the
affected current-source gates. Independent DNSSEC review and representative
measurements remain prerequisites for the specified later phases.

## Common requirements before a decision

These requirements apply to affected rows even when Remaining evidence is an
em dash. The row counts do not count these shared obligations separately.

| Requirement | Remaining evidence or action |
| --- | --- |
| Current integrated comparisons | Refresh affected comparisons beyond the nine qualified scopes. Each campaign closes only its declared comparisons. Preserve the `68700e9` freshness rejection until the broader integrated evidence is qualified. |
| Operational qualification | Specify Q042 service limits and a representative workload before qualifying load, longer soak, lock/admission cost or session capacity. Existing host measurements support only their recorded workloads. |
| Structural coverage | Measure actual current-build condition occurrences and review the proposed pairs and complete critical denominator. The four S03 CLI candidates do not discharge S05 runtime decisions. |
| Independent review and acceptance | Record the reviewer, candidate, exact original/Rust observations, field-level disposition and applicable integrated rerun. Keep every deviation pending and link a reviewed slice acceptance record before acceptance. |

## Decisions for independent review

The Remaining evidence column lists additional measurements or comparisons.
The Decision column lists the judgments reviewers must resolve after the
applicable evidence is qualified. For each ID, record the reviewer, candidate
commit, exact original and Rust observations or explicit original evidence gap,
field-level decision and passing integrated rerun before changing its status.
Report deliberate differences separately from compatibility matches.

| ID | Engineering disposition | Remaining evidence | Decision |
| --- | --- | --- | --- |
| S05-ADAPTIVE-UPSTREAM | Opt-in latency preference, bounded recovery and retry spacing with physical peer and daemon controls. | Original configured comparison, operational workload and integrated replay. | Pending independent review. |
| S05-VALIDATION-TTL-CAP | Secure RRsets retain newly received data/signature and remaining proof lifetimes; signed failing/corrected regression. | Original server comparison and integrated replay of the correction. | Pending independent review. |
| S05-NSEC3-OPTOUT-AD | Complete opt-out-dependent denial clears AD and marks conclusion data insecure while retaining authenticated NSEC3 and selected signatures. | Pinned-original complete/incomplete opt-out response comparison and integrated signed replay. | Pending independent review. |
| S05-DS-OPTOUT-COMPLETE | Parent DS denial without an exact matching owner requires the complete closest-encloser and opt-out next-closer proof. | Pinned-original incomplete/complete DS proof comparison and integrated authority replay. | Pending independent review. |
| S05-DNAME-OWNER-NODATA | Exact-owner DNAME NODATA is distinct from parent delegation; descendant denial restrictions remain. | Pinned-original exact-owner and descendant comparison. | Pending independent review. |
| S05-NSEC3-INTERVAL-CONTEXT | Malformed SHA-1 endpoint shapes and mixed zone/parameter proof sets are rejected. | Pinned-original malformed and mixed-zone comparison and integrated DNSSEC replay. | Pending independent review. |
| S05-AUTHENTICATED-REUSE | Bounded opt-in positive DS/DNSKEY reuse with route/view isolation and signed candidate checks. | Original configured comparison, complete policy matrix and current integrated replay. | Pending independent review. |
| S05-BACKGROUND-RESERVATION | Configurable foreground seats and independent background caps; held-peer candidate checks. | Original configured comparison, daemon load and current integrated replay. | Pending independent review. |
| S05-STALE-REPLY-TTL | Native reply TTL independent of retry and refresh settings, with signature-lifetime protection. | Original configured TTL comparison and current integrated replay. | Pending independent review. |
| S05-DOQ-SESSION-ISOLATION | [Technitium](DOQ-REUSE-AND-CACHE-PRESSURE.md) shared one connection across two groups. The [recorded Rust replay](doq-views-admission-refresh/README.md) matches 56 original replies in eight daemons, opening five connections by default or two with reuse, one per view. The historical [one-slot peer](../s03/DOQ-CACHE-RELEASE.md) refused the second view without a DNS query; the first still worked and the second recovered after peer restart. | Map remaining release conditions and check peer capacity under representative load. | Should opt-in reuse isolate sessions by view even when a peer limits concurrent connections? |
| S05-NATIVE-EXPIRED-EVICTION | [Technitium](DOQ-REUSE-AND-CACHE-PRESSURE.md) temporarily retained three entries at a limit of two. Rust enforces entry and byte limits, preferring entries past their stale deadline in the first 16 FIFO positions. In [paired mixed-TTL trials](../s15/doq-cache-qualification/README.md), hot refetches fell from 128 to zero. The [VM108 pair](../s15/vm108-cache-qualification/README.md) verified 557,056 replies over four 256-cycle processes, with zero candidate hot refetches and an 8-KiB RSS range per process. The [scoped expiry comparison](broad-expiry-routes/README.md) also verifies counts `[1,2,1,1]` and exact release of the expired broad charge while the narrow answer remains selected. The [recorded pressure replay](cache-maintenance-admission-refresh/README.md) matches eight original replies beside two local-authority answers. Six library processes separately verify refreshed expiry, byte-pressure victims and FIFO fallback. | Production-representative pressure, longer soak and isolated admission/lock cost beyond end-to-end churn p99. | Should Rust enforce hard limits and check up to 16 FIFO positions for expired retention deadlines, and which Q042 service limits apply? |
| S05-NATIVE-ECS-PRIVATE-WARM | Rust preserves scope-zero client ECS on cold and warm replies, while [Technitium](RESOLVER-ECS-PRIVATE.md) omitted warm ECS. The [completed route matrix](private-additional-routes/README.md) covers 180 private-source cases per executable across all default, conditional and named UDP/TCP/DoT/DoH positions, with both validation modes and direct cache observations. [Startup controls](iterative-cache-boundary/README.md) reject ECS for iterative and DNSCrypt routes. | — | Should Rust answer with a consistent warm echo despite RFC 7871 §7.5 recommending REFUSED? |
| S05-NATIVE-ECS-INFER-SPECIAL | The [combined campaign](special-source-cap-routes/README.md) verifies 26 inferred source classes at all 12 native positions with validation off/on. Original infers ECS for 14 classes that Rust suppresses, including documentation, benchmarking, protocol/anycast exceptions and transition ranges. Distinct signed peer answers expose original scoped `.85` versus native unscoped `.84` reuse. Direct observations bind source keys, actual selection and accounting. | — | Does the privacy benefit justify sharing the unscoped answer across these sources? |
| S05-NATIVE-ECS-CAP0 | The [64-profile original/Rust comparison](native-zero-coexistence/README.md#matching-pinned-original) measures both entry classes together and independent expiry. For explicit source zero, Technitium selects the unscoped `.10`/`.11`; Rust selects covering `.20`/`.21`. Cold and refreshed covering replies use original source `/0` versus Rust’s caller prefix. Both keep the live sibling usable and refetch the expired class. | — | Should Rust preserve the caller’s cold prefix and select the covering `/0` answer for explicit source zero despite the original’s unscoped choice? |
| S05-NATIVE-ECS-EXPLICIT-0NET | [Technitium](RESOLVER-ECS-ZERO-BOUNDARIES.md) forwarded the explicit 0.0.0.0/8 prefix and cached scope /8. Rust withheld it, returning source /8 and scope /0. Both made one cold and zero warm peer requests. The [observer pair](cache-state/explicit_0net.json) confirmed unscoped publication and warm selection. | — | Should the special-use guard suppress explicit 0.0.0.0/8 ECS upstream? |
| S05-ECS-UNSOLICITED | Technitium accepted an [unsolicited scoped answer](resolver-iterative-unsolicited-ecs-reference.json) and reused it across clients. Rust [rejects it before admission](NATIVE-ECS-BOUNDARY.md#unsolicited-peer-ecs-while-native-ecs-is-disabled). The [iterative replay](resolver-iterative-unsolicited-ecs-native-68700e9-pair.json) covered both validation settings.  The [observer pair](iterative-cache-boundary/README.md) confirmed no admitted answer and one retained failure. | Remaining supported Q043 route/view combinations and immutable reproduction of the historical multi-target and mixed-failure regressions. | Should a peer reply with unrequested ECS be excluded from the global cache and treated as invalid? |
| S05-ITERATIVE-DO-SIGNATURE | For iterative DO=1 with validation off, Technitium returned A with AD clear and response DO=0; Rust returned the supplied RRSIG and DO=1. The [fresh original pair and matched Rust replays](do-signature/README.md) type cold, warm and CD fields and preserve five versus four cold peer requests. [Cache observers](iterative-cache-boundary/README.md) confirmed unscoped signature-capable entries and checked/CD selection. | — | Should Rust expose the signature and retain its four cold peer requests compared with Technitium’s five? |
| S05-DO-UNVALIDATED-RRSIG | The [earlier conditional captures](do-signature/README.md) keep original global validation on: target-off replies retain DO=1 and omit RRSIG. The [encrypted route matrix](encrypted-zero-denial/README.md#results) sets original global and target validation off: original clears DO and omits RRSIG/NSEC on default and forwarder-zone paths. Rust retains client DO and supplied proofs; AD stays clear. | — | Which DO and RRSIG fields should nonvalidating replies expose? |
| S05-UPSTREAM-DO | All 73 recursive peer requests had DO set in the [Rust matrix](resolver-native-route-do-candidate.json) and clear in the [pinned job](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50446630139/job/155655053557). Peer counts matched. [Matched signed DoT and DoH/2 captures](do-signature/README.md) also record DO, answers and warm peer work. The [default-worker matrix](waiter-retry-deadlines-admission-refresh/README.md) adds 18 matching unsigned UDP profiles: first-attempt DO differs while both plain retries omit OPT. | Signed-answer and peer-work comparisons for DNSCrypt and DoQ. | Should recursive requests set DO to populate a shared cache with signatures? |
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
| S05-ECS-VALIDATION-WORK | The [CD/checked](checked-ecs-routes/README.md), [source-zero](source-zero-routes/README.md) and [exact/overlap](exact-overlap-routes/README.md) schedules retain their per-phase work differences and direct answer partitions. The [held broad-first campaign](broad-first-routes/README.md) distinguishes nine first-reply arrivals from eight completed exchanges; checked final counts are nine original versus 16 native, with zero new warm work. The [source/cap campaign](special-source-cap-routes/README.md) has equal aggregate totals but 768 per-reply differences: suppression savings offset extra native chain work. The [private-view overlap matrix](overlap-views/README.md) records 9 original versus 32 native final exchanges per checked profile; each has zero further warm work. | Load impact of the measured CD/checked and ECS-partition schedules. | Is additional validation work after CD reads and across separate ECS answer partitions acceptable? |
| S05-ECS-V6-CAP-REPLY | The [all-route cap comparison](special-source-cap-routes/README.md) repeats the exact frozen IPv6 parent and extends it across all 12 positions and both validation settings. Original returns source/scope /56 and /128 cold, then /64 and /56 warm. Rust preserves /64 and /128 on all reads. Direct observers retain the /64 client, /56 key/network and /128 report separately, selecting the same warm object. | — | Should Rust preserve the client /64 and the reported /128 scope on both reads? |
| S05-ECS-ZERO-UPSTREAM | The [12-position chronology](source-zero-routes/README.md) verifies both client/ECS families and validation settings. Rust sends explicit family/source-zero ECS with no address bits; all original counterparts omit it. Ordinary prefixes and trust queries are checked separately. | — | Should explicit source zero reach the selected peer? |
| S05-ECS-ZERO-WARM | The [route chronology](source-zero-routes/README.md) verifies 384 paired replies and direct state across all 12 positions. With both entries retained, Rust selects covering `.20` and echoes source/scope /0; Technitium selects unscoped `.10` and omits ECS. Both have zero additional warm peer work. | — | Should a warm reply echo the client’s source-zero option? |
| S05-ECS-VIEW | The [576-process absent-peer-ECS matrix](absent-peer-ecs-views/README.md) covers all 12 native positions, both client/ECS families and validation settings with direct wire and cache state. Original warm replies expose private /32 or /128 scope; Rust reports zero and keeps both views separate through live reads and held refresh. Native state preserves absent provenance and distinct old/fresh source keys, selecting fresh data afterward. The [overlap matrix](overlap-views/README.md) separately retains six first-reply private host scopes with validation off; warm private markers persist across both upstream families. | — | Should absent peer ECS yield public scope zero while cache entries stay private to each view? |
| S05-ECS-VIEW-UPSTREAM | The [584-process view matrix](short-source-views/README.md) covers all 12 native positions, both client/ECS families and validation settings. Original forwarding groups omit public ECS in all 480 leaf requests. Rust sends only the declared public prefix, with no private host marker; live and expired reads retain separate view state. The [two-view overlap matrix](overlap-views/README.md) confirms omitted original versus public-only native disclosure across both upstream socket families. | — | Should genuine client ECS reach the selected peer while private view markers stay local? |
| S05-SHARE-STRICT | Eligible multi-target unsigned A lookups share work across name case and ID while preserving client and namespace boundaries. The [paired replay](ETCHDNS-FORWARDING.md#s05-sharing-001) covered timeouts, surviving callers and warm replies. | Unmatched original EDNS variants and MC/DC pairs for eligibility, private scope, signed requests and reply rebinding. | Should case variants share work when each caller receives its own question spelling? |
| S05-UDP-STALE-ID | A complete preceding-ID reply caused [Technitium](RESOLVER-UDP-LATE.md) to cache SERVFAIL for ten seconds with EDE 0 and 13. [Rust](resolver-udp-late-native-pair.json) waited for the matching A and served it warm without extra peer work. [Port-reuse trials](cache-state/README.md#literal-udp-source-port-reuse) also ignored the actual completed transaction’s reply after its port was reused. The [observer](cache-state/udp_late.json) confirmed publication and warm selection. | — | Should Rust wait for the matching reply even though this suppresses the mismatch diagnostic? |
| S05-UDP-STALE-MALFORMED | [Technitium](RESOLVER-UDP-LATE.md) and [Rust](resolver-udp-late-native-pair.json) ignored three-byte and one-byte late packets, then cached and reused the correlated A. [Literal port reuse](cache-state/README.md#literal-udp-source-port-reuse), [cache reads](cache-state/udp_late.json) and a [new failing/corrected pair](cache-state/malformed-regression.json) cover the earlier gaps. | — | Should uncorrelated malformed bytes be ignored within the existing deadline? |
| S05-TC-INCOMPLETE | After a correlated incomplete TC reply, [Technitium](resolver-tc-incomplete-reference.json) retried over TCP with the same ID. The [corrected Rust pair](resolver-tc-incomplete-native-pair.json) matched cold UDP/TCP work, A TTL 60 and zero warm requests. Earlier Rust `e31eefa` returned SERVFAIL. The [cache observer](cache-state/tc_incomplete.json) confirmed TTL-60 publication and warm selection.  The [reconstructed unit pair](cache-state/README.md#reconstructed-incomplete-tc-regression) failed twice at TCP accept on the original source and passed twice after correction; wrong-ID controls passed on both. | Internal parse category and wider TCP/ECS controls. | Should the incomplete correlated reply trigger TCP fallback? |
| S05-VIEW-ATOMIC | [Rust](resolver-view-atomic-native-candidate-a.json) and its [repeat](resolver-view-atomic-native-candidate-b.json) replaced each view entry atomically and made zero warm requests in three schedules. [Technitium](RESOLVER-VIEW-ATOMIC-NATIVE.md) made `[1,1]`, `[0,1]` and `[1,1]`. The [observer pair](cache-state/view_atomic.json) confirmed both retained route entries and each warm selection in all three arrival schedules. | — | Should Rust keep atomic replacement despite the different warm traffic and retained state? |
| S05-PEER-BROADCAST | [Technitium](FORWARDING-PEER-BROADCAST.md) admitted and selected a limited-broadcast forwarder. Rust rejects 255.255.255.255 before readiness. | — | Should a broadcast destination prevent startup? |
| S05-SOURCE-ADMISSION | [Technitium](RESOLVER-SOURCE-SETTINGS.md) used `192.0.2.10` for unspecified, multicast and broadcast settings. After removal of `192.0.2.11` from loopback, the running process still sent from that address. Rust rejects invalid sources and fails an unavailable bind before sending. | Test restart and rebind separately to identify how Technitium selects the source. Compare IPv6 outbound binding, more address types and the equivalent Rust management request. | Should invalid or unavailable source bindings always fail explicitly? |
| S05-PROXY-WAITERS | The optional [trusted proxy limit](ROUTE-AND-CACHE-TRIALS.md) caps pending recursive requests per canonical client IP alongside the transport peer cap. | Two-client original comparison, cancellation and mixed TCP/UDP load. | Should excess recursive requests be dropped per proxied client? |
| S05-PEER-HEALTH | [Endpoint health](ROUTE-AND-CACHE-TRIALS.md) and [per-question backoff](ETCHDNS-FORWARDING.md#s05-failure-001-and-s05-forward-002) are opt-in. Technitium retried both peers after SERVFAIL. Rust saved one repeat send and the delayed peer answered when its sibling was silent. | Pinned timing after a confirmed post-send timeout, recovery and latency under load, and MC/DC for scheduling and failure recording. | Should either policy be enabled by default given the fallback delay and peer-work savings? |
| S05-DOT-REUSE | Rust [reuses authenticated DoT streams](DOT-CONNECTION-PROFILE.md#bounded-sequential-reuse) for sequential misses within the same namespace, endpoint, source and TLS identity, subject to idle and age limits. | Paired original connection counts, certificate rotation, mid-exchange disconnect races and dedicated-host load. | Are these limits and isolation boundaries sufficient for sequential DoT reuse? |
| S05-DOT-TRUST | Rust requires an explicit CA and partitions cached answers and in-flight work by TLS name and trust digest. [Technitium](RESOLVER-DOT.md#pinned-default-trust-source-check) uses `SslStream` with the target host and no custom validation callback. | Default trust-chain acceptance on a deployment host. | Should DoT require an explicit CA and separate entries by trust configuration? |
| S05-NEG-ADMISSION | [Technitium](RESOLVER-NEGATIVE-MALFORMED.md) cached unrelated SOA data and failed on a one-byte EDE. [Rust](resolver-negative-malformed-daemon-current-a.json) rejects the unrelated SOA and caches a covering denial for 20 seconds after stripping malformed EDE. [Historical cache observations](ADMISSION-CACHE-OBSERVATION-92A7F45.md) and the [current eight-daemon refresh](admission-cache-current/README.md) confirm both paths. | Stale-state effects, other routes and wider Q027 controls. | Should a covering SOA be mandatory and a malformed diagnostic be discarded independently? |
| S05-POS-EDE-ADMISSION | With a one-byte EDE, [Technitium](RESOLVER-POSITIVE-EDE.md) cached SERVFAIL for ten seconds. [Rust](resolver-positive-ede-native-a.json) stripped the diagnostic and cached A for 30 seconds. [Historical cache observations](ADMISSION-CACHE-OBSERVATION-92A7F45.md) and the [current eight-daemon refresh](admission-cache-current/README.md) cover publication and reuse. | Stale-state effects, other routes and wider Q027 controls. | Should Rust serve the positive answer without malformed EDE while retaining valid EDE 15? |
| S05-STALE-REFERRAL | After an NS-only refresh, [Technitium](RESOLVER-STALE-REFERRAL.md) cached empty NOERROR. Rust served stale A with EDE 3 at TTL 10 then 9. The [observer](resolver-stale-referral-cache-b270ae2.json) confirmed retention and [fresh replacement](resolver-stale-referral-recovery-b270ae2.json) cleared retry in both deadline orders. | Cache-state coverage beyond the unscoped native UDP schedule. | Should Rust retain the stale A and retry state when a referral supplies neither an answer nor a covering SOA? |
| S05-STALE-SCOPE | Rust preserves [disjoint entries](resolver-ecs-stale-zero-ttl-daemon-candidate-a.json) and invalidates contradictory overlaps after TTL-zero refresh. It [refetched `192.0.2.9`](resolver-stale-broad-fallback-native-current-a.json) after a broad refresh. For a changed CNAME, [Technitium](resolver-stale-cname-scope-reference.json) served the old answer `192.0.2.16` while [corrected Rust](resolver-stale-cname-scope-native-post-fix-a.json) waited for `192.0.2.99`. Both used `[1,2,1]` peer requests. [Broad-refresh](cache-state/stale_broad_fallback.json) and [changed-CNAME](cache-state/stale_cname_scope.json) snapshots confirmed removal before fresh publication.  [Pinned source review](cache-state/SOURCE-SELECTION.md) explains shortest-prefix selection before freshness and CNAME lookup within one scope bucket. | — | Should overlapping stale data be invalidated even when that delays the changed CNAME answer? |
| S05-STALE-ZERO-DENIAL | The [UDP](signed-zero-denial/README.md) and [288-process encrypted comparisons](encrypted-zero-denial/README.md) cover both denials, ECS families and validation settings. Rust preserves TTL 0 and the caller prefix and removes overlapping broad state. Technitium returns TTL 30, echoes the capped prefix and retains expired broad and negative records. Both refetch covered data and keep the disjoint answer warm. | — | Which of TTL 0, the client prefix and overlapping-entry invalidation should Rust retain? |
| S05-STALE-ZERO-DENIAL-DO | Across the [signed UDP and encrypted routes](encrypted-zero-denial/README.md#results), nonvalidating original peer requests clear DO while Rust sets it and retains supplied proofs. Validating routes set DO and AD on both servers. Including DNSKEY warm-up, nonvalidating processes make five requests each; validating processes make 12 original versus 27 Rust requests. | — | Does shared signature storage justify setting DO on nonvalidating refreshes? |
| S05-WAITER-CAP | The [native library replay](native-waiter-lifecycle-client-admission-refresh/README.md) records limits 1/2/4/512, future cancellation and deadlines in 26 processes and 2,128 snapshots. The [original](original-waiter-lifecycle/README.md) reaches 513 attached callers. The [paired replay](waiter-deadlines-admission-refresh/README.md) covers a 6,000 ms worker; the [default-worker replay](waiter-retry-deadlines-admission-refresh/README.md) adds both late-EDNS orders and all caller transport pairings, with 56 matching paired replies. The survivor succeeds and warm reads add no peer request. | Original capacity beyond 513; other caller/worker expiry and all-callers-expired retry; daemon socket cancellation; representative mixed TCP/UDP load and structural coverage. | Should Rust enforce a bounded waiter count under overload? |
| S05-INGRESS-PEER-CAP | Rust drops the seventeenth concurrent request from one source by default and allows a configured limit up to 128. Technitium admitted 51 tasks from one address in the one-worker trial. | — | Is the configurable default of 16 appropriate for high-concurrency sources? |
| S05-MULTI-CAP | Rust accepts up to 64 concurrent targets per route and rejects 65 before readiness. Technitium queried all targets at both sizes. | Dedicated-host load measurements. | Should the ceiling stay at 64 despite the original’s 65-target behavior? |
| S05-MULTI-STALE | Rust caches only the selected peer’s answer and partitions stale data by target set and unsigned query. Six schedules replayed. | Other schedules, exact-query cache partition and integrated comparison. | Should the selected answer and retry window be shared at route level? |
| S05-MULTI-EDE-REDACTION | Technitium disclosed peer addresses. Rust redacts them in generated diagnostics and preserves upstream EDE data and code order. | — | Should generated text hide peer addresses at the cost of diagnostic detail? |
| S05-MULTI-EDE-BOUND | Two 40,960-byte diagnostics caused [Technitium](RESOLVER-MULTI-EDE-BOUND.md) to overflow and its TCP client to time out. The [four-process Rust comparison](RESOLVER-MULTI-EDE-BOUND.md#direct-explicit-peer-cache-state) returned the same bounded 41,136-byte SERVFAIL. Eight snapshots measured zero retained entries or bytes and removal of the shared flight. | — | Should Rust drop the oldest diagnostic to keep SERVFAIL encodable? |
| S05-MULTI-SHARE-STRICT | Rust shares eligible unsigned A requests with equivalent clamped EDNS payload sizes within one view and ordered target set. Flags and options must match. | Other EDNS shapes and route sets. | Should requests with different advertised sizes share work once both reach the server limit? |
| S05-DOH-TRUST | Rust requires a CA and valid name, and partitions cached answers by URI, name and trust digest. [Technitium](RESOLVER-DOH.md#pinned-outbound-https-observation) uses `SocketsHttpHandler` without a custom certificate callback. | Default trust-chain acceptance on a deployment host and failure EDE comparison. | Should DoH require explicit trust and isolate cache and in-flight work by trust configuration? |
| S05-DOH-REUSE | [Opt-in HTTP/2 reuse](DOH-CONNECTION-PROFILE.md) shares sessions across names within one view, route generation, source, peer, URI, TLS name and trust digest. Other views used separate sessions. The [pool cancellation regression](DOH-CONNECTION-PROFILE.md) at `cd2bcac` discards a reused session after a held request is cancelled over an in-memory stream. | Paired original connection counts, daemon disconnect/cancellation and reconnect races, dedicated-host load and integrated S05 replay. | Do the measured isolation boundaries justify broader HTTP/2 reuse? |
| S05-EDNS-PADDING | [Opt-in padding](EDNS-PADDING.md) rounds eligible explicit DoT and DoH queries to 128-byte blocks within the advertised limit. Rust strips reply padding before caching and delivery. The [pinned padded-reply pair](encrypted-padding/README.md) now records unpadded cold/warm replies and retained A records over DoT/HTTP/2; the ordinary Rust regression passed twice. | — | Should upstream-only padding remain opt-in for these routes? |
| S05-DOH-BOOTSTRAP | Rust requires a concrete address before readiness to avoid recursive bootstrap. [Technitium](RESOLVER-DOH.md#hostname-only-loopback-control) resolved a hostname-only `localhost` route with one authenticated HTTP/2 request and a warm hit. | General hostname bootstrap and recursive-dependency behavior. | Should hostname-only routes require an explicit bootstrap IP? |
| S05-DOH-HTTP-ADMISSION | Technitium followed a redirect and accepted DNS under text/plain. Rust enforces the configured URI, DNS media type and body limit. | — | Should Rust reject redirects, non-DNS media types and oversized responses? |
| S05-DOH-AGE | Technitium kept TTL 60 with HTTP Age 30 or 70. Rust returned TTL 30 or 0 respectively and refetched after expiry. | — | Should HTTP Age reduce DNS TTL and prevent reuse when it exhausts the TTL? |
| S05-TLS-CERT-EDE | On certificate rejection Rust returns SERVFAIL with fixed EDE 23 for EDNS clients and omits OPT for other clients. It sends no DNS payload to the peer. | — | Should DoT and DoH omit endpoint exception text from client diagnostics? |
| S05-VAL-SIG-PROOF | Technitium and Rust [returned both RRSIGs](RESOLVER-VALIDATION.md#first-production-validation-boundary) with AD set after eight peer queries. The [Rust regression](../../crates/tdns-resolver/src/dnssec.rs#L818) also passed with synthetic proof states, rejecting a bogus A paired with a secure RRSIG before a CD reply. | — | Should contradictory proof states block even a CD answer? |
| S05-NEGATIVE-SEMANTIC | On a contradictory signed NSEC denial, [Technitium](NEGATIVE-PROOF-REVIEW.md#signed-semantic-denial-controls) returned the first checked negative with AD and EDE 12. Rust returns SERVFAIL with AD clear and EDE 12, allowing CD inspection with EDE 6. [Both exact authority-integrated replays](do-signature/README.md#exact-signed-negative-schedules-with-local-authority) preserve the answer and peer-work assertions. | — | Should Rust reject the first checked denial despite the measured answer and peer-work differences? |
| S05-EDNS-RETRY-ID | [Rust](resolver-timeout-fallback-native-comparison.json) draws a new random upstream ID after EDNS timeout. Technitium reused its first ID. Both correlated the plain reply and recovered. The [default-worker matrix](waiter-retry-deadlines-admission-refresh/README.md) records both real endpoints and IDs across all caller pairings and late-response orders, with matching client replies. | — | Should each retry draw an independent ID even though the values can coincide? |
| S05-EDNS-PLAIN-UNCACHED | In the [sequential DO pair with direct cache observations](plain-retry-cache/README.md), both servers return A/TTL 60 and use `[2,0]` peer queries for DO=0. For DO=1, Technitium reuses the plain answer and clears response DO; Rust preserves DO and refetches, using `[2,2]`. Rust retains only a signature-incomplete entry and selects it warm only for DO=0. | — | Should plain data serve DO=0 while DO=1 preserves response DO and triggers another signature-capable fetch? |
| S05-EDNS-PLAIN-LATE | [Technitium](resolver-timeout-fallback-concurrent-reference.json) coalesced DO=0 and DO=1 calls and served `192.0.2.32` to both. The [updated harness](resolver-timeout-fallback-concurrent-8164c44.json) reproduced this. In the [Rust race test](FAILURE-CACHE-REVIEW.md#late-plain-retry-after-a-complete-answer), the late plain reply served its caller while the [one-slot cache](resolver-plain-late-cache-current-c362780.json) retained the signature-capable answer `192.0.2.31`. | Broader cache schedules and MC/DC for competing publications. | Should Rust keep separate lookups and preserve the complete entry despite extra peer work? |
| S05-CACHE-LIVE-EVICTION | Rust evicts at admission under bounded FIFO. [Technitium](CACHE-ADMISSION-REVIEW.md#pinned-full-live-cache-comparison) retained both names until [maintenance](CACHE-ADMISSION-REVIEW.md#pinned-maintenance-phase-follow-up). [Opt-in SIEVE](ETCHDNS-FORWARDING.md#s05-cache-admission-001) avoided 736 repeat hot queries in each paired trial. The [VM108 native-cache trials](../s15/vm108-cache-qualification/README.md) add fixed-workload pressure and per-cycle RSS/churn observations. | [Byte accounting](CACHE-ADMISSION-REVIEW.md#byte-budget-boundary) against production memory, representative workloads, eviction lock occupancy, dedicated-host churn and warm latency, and MC/DC for reclamation. | Should eviction occur at admission and should SIEVE remain opt-in? |
| S05-SIGNED-AAAA-STALE | Rust matched Technitium’s stale signed AAAA replies in three schedules replayed twice, subject to the signature lifetime bound. Validation peer work differed. Both [authority-integrated runs](cache-state/README.md#signed-resolution-with-local-authority) repeated all three AAAA stale schedules. | Signed RRset shapes beyond the directly covered A and AAAA cases. | Is the validation work difference acceptable for the matching stale replies? |
| S05-STALE-RETRY-CONFIG | Rust separates `stale_retry_secs` from cold `failure_secs`. It accepts 10–300 seconds for stale retry and rejects the former 1–9 seconds. Technitium accepts 10–900. Both 10- and 15-second controls passed. | — | Should Rust cap stale retry at 300 seconds under RFC 8767 and RFC 9520? |
| S05-STALE-SIGNATURE-EXPIRY | Technitium served expired RRSIG with AD and EDE 3 during a held refresh. [Rust](SIGNED-STALE-RERUN-870DCBA.md) waited for a fresh generation. The [later integrated run](INTEGRATION-2026-12-18-CURRENT-NATIVE.md) omitted this matrix. The [new integrated pair](cache-state/README.md#signed-resolution-with-local-authority) withheld expired signatures while refresh was held. | Original expiry observations for RRset shapes beyond directly signed A. | Should Rust wait for a valid signature even when the original serves stale data immediately? |
| S05-STALE-ZERO-TTL | Technitium returned the new A with TTL 30 and retained stale state. Rust returned TTL 0 and refetched on the next read in [unscoped](resolver-stale-zero-ttl-daemon-current-a.json) and [scoped](resolver-ecs-stale-zero-ttl-daemon-candidate-a.json) trials. The [disjoint scope](CACHE-ADMISSION-REVIEW.md#pinned-disjoint-ecs-ttl-zero-refresh) stayed warm. [Unscoped](cache-state/stale_zero_ttl.json) and [disjoint-scope](cache-state/ecs_stale_zero_ttl.json) observers confirmed removal and refetch. | — | Should Rust preserve TTL 0 and invalidate old stale data under RFC 8767? |
| S05-NATIVE-DOT-ECS | Both servers sent one capped /24 query in the [DoT comparison](RESOLVER-DOT-ECS-CANDIDATE.md) at `e432bb2`. Rust echoed /32 cold and warm and set upstream DO. Technitium echoed /32 only when warm and cleared DO. | — | Should DoT preserve the cold client prefix under RFC 7871 §7.2 and set DO on a nonvalidating route? |
| S05-NATIVE-DOH-ECS | Rust preserves the caller’s cold ECS prefix and sets upstream DO. The [signed DoH comparison](RESOLVER-DOT-ECS-CANDIDATE.md#capped-ecs-over-http2) and [source/cap matrix](special-source-cap-routes/README.md) cover both ECS families and validation settings. The [384-process IPv6 denial campaign](ipv6-encrypted-zero-denial/README.md) repeats default, conditional and named DoH2/DoT routes with authenticated proofs, direct cache state and live competing-route controls. The [two-view overlap campaign](overlap-views/README.md) supplies positive IPv6 view selection. | — | Should DoH preserve the cold client prefix and set upstream DO under the same policy as DoT? |
| S05-NATIVE-TLS-HYBRID | Rust permits [opt-in hybrid TLS](NATIVE-TLS-HYBRID-CANDIDATE.md) on native DoT and DoH default, conditional, named and ECS routes. Tests reproduced the earlier startup rejection and checked negotiation, certificate failure, source binding and fallback. | Pinned Technitium hybrid behavior, platform qualification and structural coverage. | Should the hybrid requirement apply to all these native routes when enabled? |
| S05-DNSKEY-RRSIG-TRUST | Rust requires a valid DNSKEY RRset signature after DS authentication. The [corrected replay](PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md) passed 26 workloads twice after reproducing expired-signature acceptance. [Independent vectors](PQ-DNSSEC-EXTERNAL-VECTOR-C6E631A.md) and [dual chains](PQ-DNSSEC-DUAL-CHAIN-63F278F.md) extend coverage. The [positive original comparison](pinned-pq-positive/README.md) observes unsupported algorithm 18: Insecure A, Secure DS and no child-DNSKEY query; it cannot establish original validation of a bad PQ DNSKEY signature. | — | Should every supported algorithm require a valid DNSKEY RRset signature after DS authentication? |
| S05-DUAL-RRSIG-ADMISSION | The [corrected mixed-chain replay](PQ-DNSSEC-DUAL-CHAIN-63F278F.md) passed 32 workloads twice. [PowerDNS serving BIND zones](PQ-DNSSEC-POWERDNS-AUTHORITY.md) and the [repeat](pq-dnssec-powerdns-authority-68700e9.json) accepted a valid classical signature alongside an invalid PQ signature under ordinary policy; strict policy rejected it. The [positive original comparison](pinned-pq-positive/README.md) retained both valid signatures, with original mixed-DS AD clear cold and set warm; PQ-only DS stayed Insecure. | Rollover cases with divergent policy verdicts; original invalid-sibling and signature-lifetime comparisons. | When may one valid signature suffice, and how should authenticated DS records constrain downgrade? |
| S05-ANCHOR-DNSKEY-RRSET | Rust authenticates the DNSKEY RRset with the [configured KSK](PQ-DNSSEC-BIND-RESOLVER-CANDIDATE.md) before seeking parent DS for its ZSK. [BIND parent-DS trials](pq-dnssec-bind-live-parent-ds-68700e9.json) and [PowerDNS online and presigned zones](pq-dnssec-powerdns-authority-68700e9.json) cover complementary trust paths. The [original positive baseline](pinned-pq-positive/README.md) uses a root anchor and observes unsupported PQ delegations. | Pinned-original named-child-anchor comparison and named-anchor transitions beyond tested parent-DS schedules. | Should the named KSK authenticate sibling keys before a parent lookup? |
| S05-MTL-ALGORITHM-19 | Rust implements [draft-07 algorithm 19](PQ-DNSSEC-MTL-CANDIDATE.md) separately from 18 and treats mismatched DS as Bogus. The [fork comparison](PQ-DNSSEC-MTL-CANDIDATE.md#live-verisign-fork-comparison), [ZSK](pq-dnssec-mtl-rollover-68700e9.json) and [KSK/parent-DS](pq-dnssec-mtl-ksk-68700e9.json) replays cover validation, retirement and recovery. The [original positive baseline](pinned-pq-positive/README.md) returns Insecure A, Secure DS and EDE 1 without a child-DNSKEY query; Rust validates the same independently checked fixture. | Original mismatched-DS and rollover comparisons; MC/DC. | Should the draft-07 validator and its mismatched-DS classification be accepted within the tested scope? |
| S05-MTL-LADDER-CONTEXT | Rust limits ladder reuse to one validating context and resolves response ladders before grouping RRsets. [Independent wire controls](PQ-DNSSEC-MTL-CANDIDATE.md#regression-scope) reproduced the earlier false Bogus result and passed after correction. | Lifecycle and load bounds, structural coverage and integrated replay of the context controls. | Are these context boundaries sufficient for ladder reuse? |
| S05-SIGNED-ALIAS-DENIAL | Rust authenticates the alias chain and checks denial at its terminal name. The [same-zone correction](PQ-DNSSEC-POWERDNS-RECURSOR.md) held in the [PowerDNS replay](pq-dnssec-powerdns-recursor-68700e9.json). The [cross-zone run](pq-dnssec-cross-zone-68700e9-a.json) and [repeat](pq-dnssec-cross-zone-68700e9-b.json) matched 120 replies in total. | Invalid cross-zone proofs, policy transitions, pinned Technitium comparison and MC/DC. | Should denial proof selection follow the authenticated terminal name across zone boundaries? |
| S05-CHILD-ROLLOVER-SIG | Rust keeps secure data and matching verified signatures during ZSK overlap. The [five-phase replay](PQ-DNSSEC-MTL-CANDIDATE.md#live-zsk-rollover) and [integrated repeat](pq-dnssec-mtl-rollover-68700e9.json) covered retired-key rejection and recovery. | Pinned Technitium comparison and MC/DC. | Which verified signatures should survive overlap and retirement? |
| S05-MTL-LADDER-RENDER | Rust caches full proofs and emits each identical authenticated ladder once per response in wire order. The [denial reply](PQ-DNSSEC-MTL-CANDIDATE.md#response-local-ladder-deduplication) shrank by 2,524 bytes. The [fork replay](pq-dnssec-mtl-forks-68700e9.json) verified 60 direct and 24 downstream replies. | Downstream validation across key rollover, pinned Technitium comparison and MC/DC. | Should Rust deduplicate identical ladders on the wire while retaining full cached proofs? |
| S05-PQ-REQUIRE-ADVERTISED | Strict advertised-PQ validation is opt-in. The [named-anchor controls](PQ-DNSSEC-POLICY-CANDIDATE.md#isolated-named-trust-anchors), [55-scenario policy suite](pq-dnssec-policy-68700e9.json) and [DS reuse replay](PQ-DNSSEC-DS-SIGNAL-999407E.md) cover the policy split. [Mixed-view rollover](PQ-DNSSEC-BIND-KSK-VIEWS-921E83B.md) exercised both priming orders. | Rollover with divergent verdicts, mixed-zone denial and alias policy transitions, pinned Technitium evidence and MC/DC. | Should strict views require an advertised PQ path while ordinary views accept any valid signature? |
| S05-DNSKEY-REUSE | Rust reuses authenticated DNSKEY answers within one response and verifies each RRset separately. [BIND trials](S05-DNSKEY-REUSE-48BBEC4.md) matched 360 typed replies while reducing DNSKEY requests for authenticated denials. | Pinned request counts, repeated lookups and fallback work on failed denials, and structural coverage. | Should response-local DNSKEY reuse be accepted within the tested TTL, signature and size limits? |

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
