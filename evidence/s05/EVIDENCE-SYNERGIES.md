# Shared campaigns for remaining S05 evidence

Use the [adjudication queue](COMPATIBILITY-ADJUDICATION.md) for case-specific
gaps and independent decisions. Check [runtime qualification](../README.md#current-runtime-qualification)
before reusing a build.

## Route checker and collector

The [native route replay](native-route-pairs-87a08498/README.md#checker-workload)
checked three archived cohorts with 141 subprocess calls, down from 2,064.
It loaded the cap-zero inputs once per comparison. The two live passes
ran concurrently in separate namespaces. The collector waits for both even if one fails early.
It compares reports only after both passes succeed. The [build cache](native-route-pairs-873d46f8/README.md#build-reuse)
keeps subsequent builds separate from the private executables being measured.
The [replay after the Q046 assertion fix](native-route-pairs-458cdc94/README.md)
and the [merged replay](native-route-pairs-90c79f6e/README.md) verified
the same three executable hashes across different test trees.

The [ECS exporter](../../tools/reference/export_ecs_route_replay.py)
checks and compresses one role report or witness at a time. It opens
the destination only after all privacy checks pass. The [regressions](../../tools/reference/test_ecs_route_reports.py)
cover escaping, ordering and private data in the last report.

| Source-zero view export | Peak traced bytes at `38098392` | Peak traced bytes at `b35c8f07` |
|---|---:|---:|
| [Rust reports](source-zero-views/rust-0ffdc971.json.gz) | 101,880,221 | 29,543,818 |
| [Witnesses](source-zero-views/witnesses-0ffdc971.json.gz) | 2,228,551 | 493,711 |

On Linux x86-64 with Python 3.13.5, four fresh processes ran in baseline,
candidate, candidate, baseline order. Each loaded the JSON before starting
`tracemalloc`, called `export` once per file and read the peak immediately
after each call. Both repetitions gave the reported values. All gzip bytes
matched the archived files. This measures Python allocations during export
only. Capture time, process RSS and daemon performance were outside the test.

The raw audit also streams each executable into SHA-256. With the same
two role binaries and 192 source-zero route trials from `c1ee97d7`,
peak traced bytes in `audit_records` fell from 58,529,569 and 58,529,657
at `9f5e0139` to 6,689,899 and 6,690,691 at `e0639e75`. The audit used
the same Python version and run order as the export check. Tracing began
after loading the verifiers and stopped before export. All four exports
matched the private capture byte for byte. This measurement evaluates the
collector on the recorded inputs. It grants no new runtime qualification.

## Shared setup for the next replay

The [signed replays at `e2446ad6`](signed-original-e2446ad6/README.md)
used one audited fixture-root daemon for eight Rust schedules. The paired
alias and MX controls reused the successful reference fixture for each
candidate process. For timed captures, use the [window helper](../../tools/reference/signed_reference_window.py)
and keep missed attempts outside the submitted evidence. The [signed reference driver](../../tools/reference/signed_original_cases.py)
reads its input manifest in one Git batch. The handoff and insecure-child
checks have separate source inventories.

The nine checks authenticate 16 historical expiry reports by digest
without unpacking them. Each of the 12 handoff reports is decoded once.
Across the same nine checks, this reduced calls to `gzip.decompress`
from 77 to 49. The verifier still checks each supplied build against
its pinned report and replays all handoff controls.

The [admission](../../tools/reference/admission_cache_refresh.py) and
[cache-state](../../tools/reference/cache_state_refresh.py) checkers share
the [Git batch reader](../../tools/reference/committed_sources.py) for
archived manifests. On the 28 reports retained at `30c89937`, 504
admission digests and 1,470 cache-state digests matched in 28 Git calls,
down from 1,974. This count covers the top-level source manifests only.
Current checks still compare the producer inputs with the checkout.

The [campaign registry](../campaign-inputs.json) tracks shared references
and parent reports for each campaign that uses them. Tracing the initial
checks found 386 missing file dependencies. Passing builds at `5769b4bf`
and `22f5589d` exposed 18 more after the runtime checks. The 404 missing
dependencies covered 377 evidence files across 12 campaigns. Another
16 entries cover checker and helper sources. The [regressions](../../tools/reference/test_evidence_freshness.py)
cover the archived schedules, paired manifests, shared references and
checker sources. The repair left all campaign baselines unchanged.

The [checkpoint](../material-improvements/REQUALIFICATION-CHECKPOINT.md)
tracks the S05 follow-ups. The [latest recorded source-bound follow-up report](followup-refresh-509ca8c7.json)
records 26 current passes, 20 archive-validated stale checks and no hard
failures across 46 registered checks at `509ca8c7`. The receipt predates the
checkout-isolation fixes; refresh the 46-check replay before relying on its
verifier inventory. Native zero-coexistence and pinned-original checks passed
against the source at that revision. The [current-scope aggregate](../../tools/reference/verify_s05_current_scope_aggregate.py)
checks 1,016 distinct daemon identities across cache/UDP, signed ECS, signed
authority, denial, private routes, signed UDP and iterative cache evidence. The [route and cache replay](ROUTE-REPLAY-0FFDC971.md)
records the last complete route comparison before forwarding reload.
Use the same locked stock and observer builds only where the feature set,
runtime and instrumentation match. Keep the view captures serial.

The [caller deadline replay](waiter-deadlines-9600a22b/README.md) checks
the original and both Rust roles. The [retry collector](../../tools/reference/capture_waiter_retry_deadlines.py)
reused those Rust binaries after auditing the private parent capture.
The [retry and native lifecycle runs](waiter-retry-deadlines-6d33d34d/README.md)
passed their separate audits. All three verifiers share the same
[batch reader](../../tools/reference/committed_sources.py) for Git blobs.
At `52912b8c`, the source-manifest checks matched 1,055 recorded digests
in 51 Git calls, one per report. This count excludes runtime and fixture
checks. The [registry regression](../../tools/reference/test_evidence_freshness.py)
checks the tracked input and report pairs against the verifier selections.
Before the fix, the checks found omissions in all three campaigns,
including the [missing archive pin](waiter-deadlines-fc809037/report.json).
All 82 focused tests passed after the repair.

Run `python3 -B tools/reference/verify_s05_followups.py --signed-reference`
to check all nine Q027 and Q040 comparisons independently. The reporting-off
authority run shares the reference scheduler and records each missed UTC
window privately. Verify the complete schedule after a successful capture.

Run `python3 -B tools/reference/verify_s05_followups.py` to see each
result. The [diagnostic command](../../tools/reference/verify_s05_followups.py)
reports in registry order with up to three workers. Use `--jobs 1` for
serial execution. After a runtime mismatch, `ARCHIVE PASS` covers the
recorded controls, which can have narrower scope. Exit 3 means only
requalification remains. Exit 1 indicates a failed check. See the
[offline verification guide](../README.md#offline-verification).

All 40 checks passed at `ba9cdf55`. The [three signed comparisons](signed-original-90402015/README.md)
shared the original validating server, independent signing fixtures, peer
traces and authority controls. They supplied the remaining measurements
for `S05-VALIDATION-TTL-CAP`, `S05-NSEC-SELF-RRSIG`, `S05-SIGNED-AAAA-STALE`
and `S05-STALE-SIGNATURE-EXPIRY`. At that revision, 44 of 91 pending rows needed more
case-specific evidence and 47 had no additional measurements listed.

All 37 earlier checks passed at `fc1e1e4e`. The [background admission replay](background-87ce2fb2/README.md)
combined Q025 queue pressure, Q026 sharing, Q027 stale fallback and all
16 resolver counters with local authority controls. The 24 processes
supplied the remaining case-specific evidence for `S05-BACKGROUND-RESERVATION`.
At that point 48 rows needed more evidence and 43 had no further measurements listed.

At `faaa2a34` all 36 checks passed. The two [stale TTL checks](stale-ttl-d465cf5e/README.md)
combined a configured Technitium comparison and native counters with a
signed outage replay. That comparison supplied the remaining measurements
for `S05-STALE-REPLY-TTL`.

The earlier 34 checks passed at `541f39b2`. The [three Q040 schedules](denial-corpus-8564f04e/README.md)
and [original waiter lifecycle](original-waiter-lifecycle/README.md)
passed first. The [default cache](cache-default-48af38e9/README.md),
[plain retry](plain-retry-cache/README.md), [padding](encrypted-padding/README.md)
and [five signed-cache checks](cache-signed-a7330b6f/README.md) brought
the total to 12 at `fa53ed8f`. The [VM108 pressure trial](../s15/vm108-cache-a7330b6f/README.md)
and [signed-route and multi-EDE comparisons](do-signature/README.md#replay-after-the-signature-expiry-correction)
brought it to 15 at `98ea28b8`.

The primary captures for 19 of those checks shared two daemon images. The [last two view schedules](ECS-ROUTE-REPLAY-A7330B6F.md#capture-failures-and-correction)
used a corrected collector and separate builds with matching executable
digests. Run the [six role and position captures](ECS-ROUTE-REPLAY-A7330B6F.md#repeating-the-six-captures)
serially on memory-constrained hosts. Complete the captures before
starting memory-intensive verification.

| Verified scope | Checks | Observations |
| --- | ---: | --- |
| [ECS routes and views](ECS-ROUTE-REPLAY-A7330B6F.md) | 12 | 8,832 Rust processes, 30,720 paired replies and three sets of lifecycle observations. |
| [Signed routes and denials](SIGNED-ROUTES-A7330B6F.md) | 6 | 760 Rust processes and 2,564 paired replies. |
| [Original zero-cap comparison](native-zero-coexistence/README.md#matching-pinned-original) | 1 | Reuses the ordinary zero-cap results without adding trials. |

The [two additional repeats](SIGNED-ROUTES-A7330B6F.md) at `937718fd` and
`8eb967d1` use the same zero-cap and signed UDP checks. The table counts
each schedule once.

### Build identities

The [forwarder](integrated-forwarder-a7330b6f/build.json) and all
[nine companion reports](RESOLVER-REPLAY-1024c3eb.md) have identical runtime
snapshots. Eight companion reports bind the same fixture-root daemon as
the forwarder's signed build (SHA-256 `63e513d51dec4390fac5fefabe412cdc71507c914c2b849959a706c4cacff889`).
The ninth measures the native library. Verify the retained executable against
its receipt before reuse. A matching digest does not establish that the
binary is still available.

- Freeze the [stock image](STOCK-BUILD-ISOLATION.md) before release tests
  replace it. Keep the [forwarding-index](forwarding-index-1024c3eb/report.json)
  original-first order and independent indexed, linear and observer builds.
- The [caller](waiter-deadlines-a7330b6f/report.json), [retry](waiter-retry-deadlines-1024c3eb/report.json)
  and [maintenance](cache-maintenance-1024c3eb/report.json) records share a
  deadline observer. The [admission](admission-cache-a7330b6f/report.json)
  and [cache-state](cache-state-a7330b6f/report.json) observers each have a
  different digest. Use the cache-state observer for compatible ECS work
  only after checking its overlay, feature set and expected events.
- For [Q046](../material-improvements/README.md#consolidated-resource-reporting-at-909a835d),
  use held peers to sample attached callers, cancellation, remaining owners,
  cache charges, connection retirement and shutdown with reporting off and on.
  Keep unavailable samples distinct from zero.
- Reuse the [S05-STALE-002 schedule](../material-improvements/README.md#ecs-stale-refresh-at-79e55d3b)
  for changes to cache publication. Compare the stale A, changed CNAME and
  recovery answers under the original deadlines. Preserve the concurrent
  failure and keep serial and concurrent repeats separate.
- For [Q048 and Q049](../../technitiumdns-rs/Technitium-Rust-Authority-Checks.md#authority-view-and-online-publication-extensions),
  extend the [routing setup](../s06/native-integration-1024c3eb/report.json)
  with a pinned prior generation. Check per-view answers, recursive work,
  scoped removal approval, rejected updates and restart.

Keep both original runs independent. Follow the [combination limits](#boundaries-for-combining-evidence)
for changed inputs, instrumented builds and performance runs.

## Campaign history

The [ECS-era forwarder](integrated-forwarder-06127c1f/README.md) and its
[nine companion campaigns](RESOLVER-REPLAY-74d2b654.md) used matching inputs
across three producers. Their results belong to that runtime.

The remaining sections describe the builds and queue counts at each
checkpoint. The starting queue had 35 decision-only rows and 44 rows with
evidence gaps. References to current checks below apply to those revisions.

| Campaign | Shared measurements | Gaps it can address |
| --- | --- | --- |
| ECS source and scope | One independent signed peer, all 12 route positions, both families, validation off/on, client echo, peer disclosure, actual cache selection and accounting | Special-use inference and IPv6 capped replies together; DoH special-source portion; later exact-source, overlapping scopes, source-zero views and expiry schedules |
| Session and caller lifecycle | Controlled peers with explicit accept/query/finish events, held replies, caller attachment/cancellation, source binding, task/flight state and timeout witnesses | DoT/DoH reuse, DoQ isolation, proxy waiters, waiter/multi-target caps, peer health and source admission |
| Signed data and lifetime | A common independently verified chain/alias/denial corpus, parent publications, key retirement and ordinary/strict views | Signed RRset shapes, signature expiry, alias denial, dual signatures, named anchors, MTL rollover/ladder lifecycle, strict PQ policy and DNSKEY reuse |
| Resource costs | Qualified workloads in serialized paired runs, cache pressure, RSS/retained bytes, warm latency, churn and isolated lock/admission measurements | Cache eviction/cleanup, multi-target capacity, validation work and session capacity under load |
| Measured decision coverage | Frozen case IDs and workloads in separately instrumented builds, with source-region and invocation attribution | MC/DC obligations across sharing, health, publication, eviction, TLS and DNSSEC decisions |

## Immediate combined campaign

The source/cap campaign combines 26 source classes and IPv4/IPv6 capped-echo
profiles. It reuses the original runner, native route builder, independent
Ed25519 fixtures and stock/observer binaries. Ten frozen original client
replies cover two parent primitives. All 52 source addresses passed two-way
UDP transport in an isolated loopback namespace, including scoped IPv6
link-local sources.

The shared raw auditor now accepts an explicit required/absent/optional ECS
contract and an independent query builder. Existing callers retain the
required-ECS default. Their unchanged contracts reproduced 290 broad-expiry
and 584 shorter-source raw trials before the expanded campaign. Future
cap/selection cases can reuse the same qualified wire/signature/state auditor.

The [4,036-process combined campaign](special-source-cap-routes/README.md)
supplies the evidence cells for `S05-NATIVE-ECS-INFER-SPECIAL` and
`S05-ECS-V6-CAP-REPLY`; decisions remain pending. It also supplies the
special-source part of `S05-NATIVE-DOH-ECS`; its IPv6-upstream denial/view
requirement stays separate. After that campaign, the queue had 37 decision-only rows and 42
rows with evidence gaps.

Exact-source eligibility, overlapping scopes and cross-view source-zero
schedules can reuse this machinery. Each needs its own qualified execution.

## Exact-source and overlap extension

The [1,170-process query-form campaign](exact-overlap-routes/README.md) reuses
that lifecycle and auditor without changing either shared contract. It
combines exact-source eligibility and narrow-first overlap with DO-set,
DO-clear and warm AD-request forms. Six frozen original overlap client
packets and 80 typed original exact replies match their independent parents.
Actual selection, distinct source keys and unchanged warm charges close the
stated `S05-ECS-EXACT` query-form gap; DO-clear reverse insertion and cross-view
overlap remain open.

The shared campaign also exposes `S05-ECS-AD-REQUEST`: original cold/warm AD
behavior differs from Rust's caller-preference contract. The register keeps
that new decision separate. The queue now has 39 decision-only rows and 41
rows with evidence gaps, out of 80 S05 rows. Validation-work totals remain
separate from performance; no approval or structural-coverage credit is added.

## Broad-first publication extension

The [580-process broad-first campaign](broad-first-routes/README.md) uses the
same route builder, raw packet/signature auditor and original process
lifecycle. Both cold requests reach the peer before broad-first publication;
actual state then proves both answers retained. Packet-free event witnesses
preserve arrival/release/reply/observation order for offline mutation checks.
This discharges the DO-clear reverse-insertion portion of `S05-ECS-LONGEST`;
actual cross-view overlap and remaining Q043 source combinations stay open.
The queue remains 39 decision-only rows and 41 rows with evidence gaps.

Actual-route settings now use one shared auditor helper. Its unchanged
predicates requalified all 1,170 prior exact/overlap raw trials before the
580 new trials passed. Stream readers remain responsive while replies are
held, including the original's two requests on one TCP/TLS session. Future
session/caller campaigns can reuse these events and response sinks, with
separate cancellation, disconnect, capacity and load obligations.

## Private views and upstream-family extension

The [2,320-process two-view campaign](overlap-views/README.md) combines actual
public overlap, either first-view order, DO-set/DO-clear forms, AD requests,
all 12 route positions and explicit IPv4/IPv6 upstream sockets. One retained
socket witness per trial joins the configured endpoint to actual listener
family and packet source. Direct native selection keeps four scoped entries
separate; original groups retain one private answer per view and omit public
ECS. Six original first-reply private host scopes occurred with validation
disabled, so the first-reply bound now explicitly includes that measured case.

The shared endpoint and route auditors passed fresh original common controls
and requalified all 1,170 exact/overlap and 580 broad-first raw trials. This
supplies the narrow-first cross-view and positive IPv6-upstream view portions
of the queue. Held broad-first across views, IPv6 denials, source-zero expiry,
source/cap combinations and management changes remain separate. The queue
still has 39 decision-only rows and 41 rows with evidence gaps; this campaign
narrows gaps without claiming whole-row closure or inherited coverage.

The next reusable campaign can combine cross-view source-zero coexistence
and independent expiry, reusing native IPv6 endpoints, actual route controls,
absent/explicit ECS provenance, warm selection and exact byte/index release.
It must first reproduce the original source-zero parent on unchanged common
inputs. A later signed-denial extension can reuse the same socket witnesses.
Session/caller and resource-cost campaigns need their own lifecycle or load
observations; neither is discharged by these sequential functional counts.

## IPv6 signed-denial extension

The [384-process encrypted denial campaign](ipv6-encrypted-zero-denial/README.md)
reuses the independent signed-denial corpus and stock/observer builds with
explicit IPv6 listeners and source binding. Ninety-six fresh original IPv4
controls match 576 frozen replies; 96 new original IPv6 trials match those
controls on another 576 replies, with zero measured client TTL differences.
All 288 IPv6 main trials pass raw proof/socket/configuration auditing.
Default, conditional and named DoT/DoH2 routes cover both ECS families,
validation settings and denial forms, with live route controls and direct
cache observations.

This completes the stated `S05-NATIVE-DOH-ECS` evidence cell alongside the
positive two-view matrix. The queue now has **40 decision-only rows and 40
rows with evidence gaps**. No compatibility decision or slice is approved.
Negative transitions between views and other Q043 combinations remain visible
in the guide rather than receiving credit from separate one-view schedules.

The retained original connection/exchange counts are reusable baselines for
same-input native opt-in DoT/DoH reuse trials. Such trials still need their
own candidate executions, disconnect/cancellation schedules and load evidence.
The public fixture and physical socket auditor can also support future
signed lifetime or alias/denial campaigns, with separate expected results.

## Source-zero view and expiry extension

The [2,344-process lifecycle matrix](source-zero-views/README.md) combines
source-zero disclosure, exact/covering coexistence, view partitioning,
independent expiry and cleanup at all 12 native positions. Both client/ECS
and upstream socket families, validation settings, targeted expiry classes
and first views run twice. Forty fresh original controls match 168 frozen
client inputs and typed results before qualified main capture. Main original
raw audits precede candidate replay.

All 768 observer profiles release exactly one expired key, index member and
byte charge while preserving the sibling. Actual selections, distinct source
keys on identical /0 networks and later covering refetches remain visible.
The original app's one private object per group stays distinct from the
core-forwarder's two-class control. This closes the stated cross-view/expiry
cell for `S05-ECS-ZERO-COLLISION`. The queue now has **41 decision-only rows
and 39 rows with evidence gaps**; no decision or slice is approved.

The shared collector now bounds parallel jobs and preserves declared result
order. Its process helper cleans up owned descendants after success, failure
and timeout while holding the leader PID until cleanup. Tests cover each
exit and actual parallel overlap. Existing collectors keep serial defaults;
fresh common-input controls requalify their protocol boundary. This improves
capture reliability without claiming daemon throughput or performance credit.

The physical/expiry witnesses and independent zero-scope corpus can support
later reconfiguration and mixed-source lifetime cases. Each new schedule
still needs its own execution. Source-region instrumentation, session races,
service limits, representative load and independent review remain separate.

## Next shared campaigns

The [native caller lifecycle campaign](native-waiter-lifecycle/README.md) now
supplies direct attachment, cancellation, configured saturation, caller-deadline
and task/cache-state observations together: 26 isolated processes and 2,128
snapshots, with stock/observer controls for queue joining, late peer data and
authority publication. This narrows `S05-WAITER-CAP`; the queue remains 41
decision-only / 39 evidence rows. Original saturation and paired timeout edges,
daemon socket disconnects and mixed-transport load retain their own gaps.

The [original continuation campaign](original-waiter-lifecycle/README.md) now
measures actual original attachment through 513 callers on unchanged server
assemblies. Fourteen fresh processes include legacy/observer common controls,
and each observer calibrates zero/positive counts and rejects unknown runtime
states. This supplies a bounded original counterpart to the native receiver
observations. The paired matrix below reuses those counters and controlled
peer release; capacity beyond the declared bound and real socket
cancellation still need their own observations. The queue stays 41/39.

The [paired deadline matrix](waiter-deadlines/README.md) now connects actual
original continuations and native daemon receiver/permit state to physical
UDP/TCP clients. Thirty-two processes yield 32 identical paired reply bytes
and exact surviving-work/cache observations. The controlled release waits
for the first timeout reply, so a new caller budget cannot be inferred from
an unanswered socket. The longer native worker budget keeps EDNS retry out
of this schedule; its default-budget transition, real socket cancellation
and representative mixed load remain separate. The queue stays 41/39.

The [transport-counter refresh](waiter-deadlines-counter-refresh/README.md)
reuses the frozen schedule and observers on runtime `bd76b9df`. All 32 fresh
processes passed, all 104 client reply records match the historical campaign,
and the complete raw audit passed. Separate archive/current checks preserve
the old report while enforcing current-runtime identity for the refresh.
This supplies the deadline replay after the counter change; other affected
campaigns and new schedules retain their own freshness and evidence gaps.

The [default-worker matrix](waiter-retry-deadlines/README.md) reuses the audited
native parent binaries and observer overlays with a new original-first recipe.
It records 56 processes, both retry endpoints, both late-EDNS response orders,
all four caller transport pairings and actual default-worker state. Fifty-six
paired client replies match byte-for-byte. This closes the declared 2,000 ms
caller/default-worker retry schedule; other expiry and cancellation schedules,
representative load and structural coverage retain their own gaps.

The [native-library refresh](native-waiter-lifecycle-counter-refresh/README.md)
repeats all 26 processes against the counter runtime. Its 2,128 snapshots match
the archived campaign after excluding process IDs. This requalifies waiter-limit
and future-cancellation cells for that runtime without transferring daemon
socket or load credit. The verifier retains the old report at its recorded source and
requires current-runtime identity for the refresh.

The [pool-runtime library](native-waiter-lifecycle-pool-refresh/README.md),
[paired deadline](waiter-deadlines-pool-refresh/README.md) and
[default-worker retry](waiter-retry-deadlines-pool-refresh/README.md) refreshes
reuse the frozen inputs and audited observers on the `d66c0185` runtime.
Their 26/32/56 processes retain separate results and scope. The native builds
are at `451cb1b8`; the retry recipe at `5525917f` pins the new paired report as
its build parent without replacing the original baseline. The subsequent
`0929a981` and `fceaca8f` runtime changes reopened source freshness for all three.
Reuse can reduce setup work, but cannot transfer current-source credit or close the
remaining 39 row-specific gaps without their own observations.

The [encrypted-runtime library](native-waiter-lifecycle-encrypted-refresh/README.md),
[paired deadline](waiter-deadlines-encrypted-refresh/README.md) and
[default-worker retry](waiter-retry-deadlines-encrypted-refresh/README.md)
replays requalified their declared scopes on the recorded runtime in 26, 32 and 56 fresh
processes. Native builds are at `6948d1ba`; the retry producer `b9c7f5c5` pins
the new paired report as its build parent. These UDP-peer/library campaigns
include the new encrypted implementation in their source snapshot without
claiming coverage of its lifecycle behavior. Other schedules, integrated
replay, structural coverage, representative load and independent review remain
open.

The next lifecycle campaign can share explicit peer-arrival, held-reply,
caller-attachment, cancellation and flight-release events across proxy
waiters, waiter saturation and DoT/DoH disconnect schedules. A peer query or
an unanswered socket alone does not prove that a caller attached. Keep each
protocol's session lease, per-caller deadline, resulting cache state and
replacement connection observable. The existing original connection counts
can be common-input controls; they cannot stand in for the new schedules.

The remote S03 [compiled-pattern observer](../s03/current/ECS-PATTERN-HARDWARE.md)
and [construction review](../s03/current/ECS-CONSTRUCTION.md) also offer a
shared method for bounded invocation attribution and complete wrapper-source
accounting. The latter remains a proposal awaiting semantic and infeasibility
review. Reuse its method and applicable source facts while retaining every
unobserved S05 condition; do not convert the proposal into measured pairs or
approval. Neither remote update changes the S05 campaign's runtime inputs.

## Boundaries for combining evidence

- Retain immutable original and candidate identities, source manifests,
  workload hashes and independent expected results. A changed fixture or
  comparator needs matching old/new original controls before Rust replay.
- Share peer generation, route setup, input schedules and raw auditing;
  retain each profile's protocol, source, prefix, scope, proof, cache object,
  selected answer and peer/session work.
- Functional captures may run concurrently in isolated namespaces. Their
  timing is not performance evidence. Performance runs need serialized,
  alternating baseline/candidate order, fixed samples and warm-up, an explicit
  background-load policy and retained failures. Different answer or security
  semantics cannot establish an optimization speedup. Deployment service
  limits and workload representativeness still need explicit decisions.
- S03's source-region and bounded-invocation attribution can be reused for
  S05. New sites still need actual compiled condition occurrences and
  observed pairs in the declared release configurations. Functional replies,
  truth tables and profiler totals do not provide inherited MC/DC credit.
- Custom-CA loopback fixtures do not establish deployment-default trust-chain
  acceptance. A local authority control does not replace authority-integrated
  alias/denial or later management API evidence. Direct pool state does not
  establish separate backend alias/terminal cache objects.

Use the [adjudication queue](COMPATIBILITY-ADJUDICATION.md) as the closure
ledger. Link the observations that discharge each evidence cell, then leave
reviewer decisions and unexercised conditions visible.

## Current cache maintenance and authority replay

The [cache-maintenance replay](cache-maintenance-admission-refresh/README.md) reuses the
frozen current-runtime stock executables. Two daemons match eight original
pressure replies and two independently specified local authority answers.
Six library processes separately exercise refreshed expiry, exact byte
reclamation and FIFO fallback. Reusing the build parents avoids another build
while preserving separate test configurations and evidence scopes. This
refreshes functional evidence; the queue remains 41 complete row-specific
cells and 39 gaps. Representative load, isolated lock/admission cost,
structural coverage and independent review remain separate obligations.

## Admission-runtime refreshes and reusable build parents

The [native integration refresh](../s06/native-integration-admission-refresh/README.md)
retains 38 recorded daemons and 450 client observations with its known routing
and referral differences separate. Its producer `8f9330b9` also records the
[default-worker retry](waiter-retry-deadlines-admission-refresh/README.md),
[DoQ views](doq-views-admission-refresh/README.md) and
[cache-maintenance](cache-maintenance-admission-refresh/README.md) refreshes.
They bind the qualified [paired deadline parent](waiter-deadlines-admission-refresh/README.md)
at `9dc5d471`; cache maintenance separately binds the published
[library parent](native-waiter-lifecycle-client-admission-refresh/README.md)
at `1c88bd37`. A separately audited library replication at `5ab8d138` produces
identical binaries and non-PID snapshots. Both immutable reports are checked.

This closes the six declared freshness scopes after `f621db4c`, while keeping
current-runtime checks mandatory. Versioned parent descriptors carry exact
committed paths and checksums; historical reports keep their fixed parents.
DoQ and S06 collection run fresh unrecorded controls before recorded trials.
All retained raw artifacts pass their separate audits.

The [stock-build correction](STOCK-BUILD-ISOLATION.md) records the rejected
shared-cache substitution and complete corrected capture. Rebuilding every
repository path package once, then sharing qualified frozen binaries, avoids
rebuilding for each dependent campaign while preserving actual build identity.
New schedules still need their own independent expectations and observations.

At this checkpoint the queue had 41 recorded evidence cells and 39 gaps.
The full verifier reached the runtime guard at `68700e9`.
Representative load, service limits, physical cancellation, remaining route and
lifetime schedules, measured structural coverage and independent review remain
open. Shared setup grants no inherited behavior, coverage or acceptance credit.

## Forwarding index and prior-scan comparison

The [forwarding-index campaign](forwarding-index-current/README.md) reuses the
qualified stock executable and four independent original selector fixtures.
It adds 16 configurations and two views, retaining the exact prior scanner
inside the current daemon. Both selector variants match 480 original
observations per pass; six index/prior-scan/observer daemon runs each match
769 original client outcomes and peer-work observations. Retained raw binaries,
overlays, compiler streams and configuration/observer logs pass audit.

The capture producer remains frozen at `b34d9a0c`; later verification is bound
separately at `decd26ab`. A clean producer checkout permits reuse without
changing frozen build sources or relaxing freshness checks. The corrected
root decoder and explicit-peer DO=0 contract retain rejection regressions.
This closes the stated original/index/prior-scan comparison gap, outside the
39 row-specific evidence cells. Counts remain 41 recorded cells and 39 gaps.
Physical TLS/DNSSEC, live reload races, load/performance, measured coverage and
independent acceptance receive no credit. The main verifier checks this seventh
scope before preserving its broader integrated-forwarder freshness rejection.

## Current positive/negative cache admission

The [admission refresh](admission-cache-current/README.md) shares the frozen
negative SOA/EDE and positive EDE fixtures across stock and observer runs.
Eight daemons provide 48 client outcomes and 24 direct cache snapshots, with
unchanged typed client/peer results and original differences kept separate.
A task-owned dependency-cache copy permits fresh repository compilation for
both variants without altering the donor or rebuilding external dependencies.
The new stock image matches the qualified daemon byte-for-byte; all raw build
and execution audits pass. This infrastructure can support later admission and
stale-state extensions, which still need their own observations.

This refresh closes the common admission-source freshness gap. The 39
row-specific gaps remain, including stale-state effects and other routes for
the two admission deviations. The main verifier now checks eight current
scopes before retaining its broader `68700e9` rejection. Source reuse supplies
no additional coverage, performance or independent acceptance credit.

## Shared cache-state baseline for material improvements

The [current cache-state campaign](cache-state-current/README.md) groups all
13 existing schedules against one qualified stock image and one separately
compiled cache observer. Fifty-two isolated trials execute 72 daemons and
retain 108 direct snapshots. Existing semantic checks and independently frozen
peer inputs remain in force; full packets stay private behind typed fields and
digests. The task-owned dependency target is reused sequentially, with every
repository package rebuilt for the observer and each executable frozen before
further target use.

This gives S05-A through S05-E a preserved current baseline and a reusable
regression matrix. New runtime changes still require fresh applicable evidence.
Signed authority integration, source-port reuse, representative workloads,
structural coverage and independent review remain separate. The ninth
campaign closed only its common source-freshness scope. The ledger then had
41 recorded cells and 39 gaps.
