# Verification evidence

Start with the [slice gates](../technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates)
and [behaviour questions](../technitiumdns-rs/Technitium-Rust-Behaviour-Questions.tsv).
A report describes the source, inputs, build and schedule it names. Some
archived filenames contain `current`. Use the source checks below to determine
which reports still apply to the checked-out runtime.

## Current runtime qualification

<!-- replay status -->

[Replay at `c0a58dcd`](material-improvements/replay-c0a58dcd.json) recorded **5 of 35 campaigns passing**.

- `native-lifecycle` — **failed (inputs require requalification)**
- `native-admission` — **failed (inputs require requalification)**
- `authority-routing` — **failed (inputs require requalification)**
- `caller-deadlines` — **failed (inputs require requalification)**
- `forwarding-index` — **failed (inputs require requalification)**
- `integrated-forwarder` — **failed (inputs require requalification)**
- `transport-inventory` — **failed (inputs require requalification)**
- `transport-mapping` — **failed (inputs require requalification)**
- `transport-admission-options` — **failed (inputs require requalification)**
- `transport-listener` — **failed (inputs require requalification)**
- `transport-http` — **failed (inputs require requalification)**
- `waiter-retry` — **failed (inputs require requalification)**
- `doq-views` — **failed (inputs require requalification)**
- `cache-maintenance` — **failed (inputs require requalification)**
- `cache-state` — **failed (inputs require requalification)**
- `transport-release-harness` — **failed (inputs require requalification)**
- `transport-receive-harness` — **failed (inputs require requalification)**
- `transport-listener-tls-current` — **failed (inputs require requalification)**
- `authority-handoff` — **failed (inputs require requalification)**
- `denial-handoff` — **failed (inputs require requalification)**
- `insecure-child` — **failed (inputs require requalification)**
- `quiescence-copies` — **failed (inputs require requalification)**
- `s05-followups` — **requalification required**
- `s04-policy-feed` — **failed (inputs require requalification)**
- `q042-target-host-qualification` — **unqualified (inputs require requalification)**
- `s03-udp-wire-limits` — **failed (inputs require requalification)**
- `s05-adaptive-health-regressions` — **failed (inputs require requalification)**
- `s05-native-route-pairs` — **failed (inputs require requalification)**
- `s05-doh-fin-explicit-comparison` — **failed (inputs require requalification)**
- `s05-doh-fin-native-comparison` — **failed (inputs require requalification)**

<!-- end replay status -->

The [checkpoint](material-improvements/REQUALIFICATION-CHECKPOINT.md)
records the baseline changes and the remaining [Q042 deployment requirements](performance/q042-qualification-plan.json).
The results apply to the named revision. Check input freshness separately
before reusing them. This `5 of 35` replay is historical and does not describe
the current 37-campaign registry. The [latest recorded S05 follow-up report](s05/followup-refresh-509ca8c7.json)
records 26 current passes, 20 stale checks that passed archive validation, and
no failures at `509ca8c7` across 46 checks. Its verifier digest inventory
predates the checkout-isolation fixes, so refresh the 46-check replay before
relying on it as current verifier evidence. The table below follows the
verifiers' selections.

### Selected reports

<!-- selected reports -->

The [registry](campaign-inputs.json) lists **37 campaigns**.
The configured-route Q046 check runs separately.

| Selected report | Producer |
| --- | --- |
| [Q046 configured routes](material-improvements/candidate-resource-comparison.json) | `49bf250a` |
| [Q046 DNSCrypt](material-improvements/dnscrypt-ownership-current/manifest.json) | `dd88e4da` |
| [S03 transport inventory](s03/current-refresh-281598fe/summary.json) | `281598fe` |
| [S04 policy feed](s04/feed-status/decisions-5963cd6d.json) | `5963cd6d` |
| [S05 integrated forwarding](s05/integrated-forwarder-0ef9624d/build.json) | `0ef9624d` |
| [S05 current-source requalification](s05/integrated-forwarder-current-source-requalification.json) | `4e8cfc50` |
| [S05 current integrated process matrix](s05/integrated-forwarder-current-397c3926/manifest.json) | `397c3926` |
| [S05 current signed ECS matrix](s05/signed-ecs-current-d38f800a/builds.json) | `d38f800a` |
| [S05 current signed authority pair](s05/integrated-current-e9f2c737/build.json) | `e9f2c737` |
| [S06 routing and referrals](s06/native-integration-5751d66b/report.json) | `5751d66b` |
| [S15 VM108 mixed TTL](s15/vm108-cache-c76eb208/report.json) | `c76eb208` |

The DNSCrypt capture at `dd88e4da` is the selected current-source pair. Its
current-source verifier passes with 14 lifecycle samples, four peer requests,
four client replies and 24 listener observations. Original counters remain
unavailable, not measured zero. Earlier replay records predate this pair. The
[replay at `69db1787`](material-improvements/replay-q046-dnscrypt-69db1787.json)
passed with `unchanged_inputs`.

<!-- end selected reports -->

## Earlier runtime checks

The [forwarding comparison at `4d5426ec`](s05/integrated-forwarder-4d5426ec/README.md)
covered 134 release tests and 162 daemons. Its [execution record](material-improvements/integrated-forwarder-4d5426ec-execution.json)
binds five rebuilt roles and the independent expectations. The [merged verification at `873a8b3a`](material-improvements/verification-873a8b3a-s03-merge.json)
records workspace and feature checks on the schema-6 runtime. The [partial S03 captures](s03/source-inventory-d063d3e0/README.md)
and [schema-6 ownership pair](material-improvements/Q046-NATIVE-SOCKETS.md#schema-6-ownership-at-6b5c4855)
retain their original scope.

### Route sharing before schema 6

The [route-sharing checkpoint](material-improvements/REQUALIFICATION-CHECKPOINT.md)
records 14 passing campaign replays. The [forwarding](s05/integrated-forwarder-0679be00/README.md)
and [DoH FIN](s05/doh-fin-comparison-444859f0/README.md) comparisons cover the
updated resolver. The full gate next rejects stale S05 retry-deadline evidence.
Seventeen input sets still require requalification.

### Ownership replay before route sharing

[Clean-snapshot replay at `30757360`](material-improvements/replay-30757360-forwarder-fin.json)
passes integrated forwarding and the [current DoH FIN comparison](s05/doh-fin-comparison-d063d3e0/README.md).
Only these two baselines advance: two unchanged input sets and 29 requiring
requalification out of 31. The [replay record](material-improvements/replay-30757360-forwarder-fin-execution.json)
records 91 checker test executions, current Q046 checks and the aggregate stop
at stale S03 source inventory. Independent review, MC/DC and slice acceptance
remain open.

The [fresh forwarding cohort at `d063d3e0`](s05/integrated-forwarder-d063d3e0/README.md)
passes 134 release tests and the complete 162-daemon integrated comparison.
The [execution record](material-improvements/integrated-forwarder-d063d3e0-execution.json)
binds five separately rebuilt roles and 118 inputs, including 82 forwarding
test and fixture inputs. The aggregate gate now passes forwarding and stops
at stale S03 refresh-inventory source. The snapshot replay above covers both
forwarding and FIN; independent review, MC/DC and slice acceptance remain open.

### Prior ownership verification

At `61ac5547`, the merged ownership-reporting runtime passes all **1,292
workspace tests**, with zero failures and 16 ignores, plus formatting, locked
offline Rust 1.99.1 build and all-target Clippy with warnings denied. The
[verification record](material-improvements/verification-61ac5547-ownership-merge.json)
records the 210 provenance/archive regressions, eight ECS controls, 57 current
Q046 scope tests and repaired historical adapters. The Q046 pair at that revision
passed 13 mappings, 46 candidate controls and 14 original controls.

All **31 campaign input sets require requalification** after the production
ownership and source changes. The aggregate gate passes Q046/Q045 and next
rejects stale integrated-forwarder runtime source. The earlier forwarding and
FIN qualifications retain their tested-source scope. The
[S03 primitives at `9a409df0`](s03/source-inventory-9a409df0/README.md) remain historical; its current pointer
and campaign baselines have not advanced. Independent review, MC/DC, broader
lifecycle counterparts and slice acceptance remain open.

### Earlier tested revisions

[Snapshot replay at `2d2d10a7`](material-improvements/replay-2d2d10a7-fin.json)
passes the corrected FIN comparison after merging remote `db51cdda`.
The [integration record](material-improvements/replay-2d2d10a7-fin-execution.json) records
38 rerun Python tests and complete runtime-object equivalence with the
qualified `d6285f09` source. The registry has one unchanged input set and 30
requiring requalification out of 31; only the FIN baseline advances.
The incoming UDP artifact/root/provenance replay fixes are retained, but its
current-runtime release capture still requires requalification.

The [integrated forwarding cohort at `e3355cf2`](s05/integrated-forwarder-e3355cf2/README.md)
passes five separately built executable roles, 134 release tests, 94 authority
controls, 512 signed ECS replies, 256 snapshots and 16 denial publications in
162 distinct daemon processes. The [execution record](material-improvements/integrated-forwarder-e3355cf2-execution.json)
retains excluded attempts and private log digests. Source binding now covers
82 forwarding test and fixture inputs independently read from Git.

[Clean-snapshot replay at `7f301dd3`](material-improvements/replay-7f301dd3-forwarder-fin.json)
passes integrated forwarding and the corrected FIN comparison. The
[execution record](material-improvements/replay-7f301dd3-forwarder-fin-execution.json)
records unchanged production inputs after the Q046 checker merge, 98 checker
test executions across two batches and the passing current Q046 comparison.
Only these two campaign baselines advance: **two unchanged input sets and 29
requiring requalification out of 31**. Q046 revision 24 remains open.

[Schema-3 integration replay at `4975924f`](material-improvements/replay-4975924f-forwarder-fin.json)
passes both scoped campaigns after merging remote `0a545acc`. Its
[record](material-improvements/replay-4975924f-forwarder-fin-execution.json)
retains the rejected earlier push, 46 rerun checker tests and the policy-only
S03 re-derivation. The original build/capture identities remain unchanged;
the two tested baselines advance again.

Aggregate `verify_evidence.py` passes forwarding and next rejects stale S03
refresh-inventory source bindings. Other campaigns, independent review, MC/DC
and slice acceptance remain open; the aggregate gate has not passed.

The [DoH body-read diagnostic correction](s05/doh-fin-comparison-d6285f09/README.md)
at `d6285f09` matches the frozen original EDE 0/13 pair in eight new Rust
processes, with zero diagnostic differences. The earlier missing-EDE findings
remain archived. All 75 DoH schedules and 1,292 workspace tests pass, with
16 ignores; Rust 1.99.1 locked offline build, formatting and Clippy pass.
Two fresh Q046 captures requalify 13 mapped fields and reject 43 controls.
Q033/Q046, original native/H1/reset/trust counterparts, remaining lifecycle
work, load, MC/DC, independent review and slice acceptance remain open.

After merging remote `9b5702f0`, [FIN snapshot replay at `2a8b6f64`](material-improvements/replay-2a8b6f64-fin.json)
passes with the stricter runtime-freshness policy. All 98 affected Python tests
pass again; [validation](material-improvements/replay-2a8b6f64-fin-execution.json) records
the scope. Only the FIN campaign baseline advances. EDE diagnostics remain
unadjudicated; the earlier UDP private-artifact replay gap remains open.

[Snapshot replay at `7eab89f6`](material-improvements/replay-7eab89f6-fin.json)
passes `s05-doh-fin-explicit-comparison`. The selected UDP destination checker
fails on a missing private build log before raw profile replay; this is a
local-artifact replay gap, not an observed UDP regression. The
[execution record](material-improvements/replay-7eab89f6-fin-execution.json) retains that
failure and an earlier disk-full checkout attempt. Tracked-input freshness is
**two unchanged and 29 requiring requalification out of 31**; other campaigns
were not replayed. Making the UDP raw replay portable remains open.

The registry now contains **31 campaigns**. The new
`s05-doh-fin-explicit-comparison` campaign checks the paired functional
assertions and preserves all eight open diagnostic differences. Its baseline
contains the published normalized cohort and strict replay wrapper. Other
campaign baselines retain their prior scope; a passing FIN checker does not
approve the diagnostic difference or accept S03/S05.

The [paired original/Rust active FIN comparison](s05/doh-fin-comparison-74dd6c9e/README.md)
at capture source `74dd6c9e` verifies 12 fresh processes across TLS 1.2/1.3:
72 replies, 48 POSTs, 12 FIN commands and 24 silent warm reads. Functional
answer/work/ownership assertions pass. All eight Rust FIN failures omit the
original EDE 0/13; diagnostic compatibility and Q033 remain open. The daemon
is the unchanged `89252587` build; its prior Rust test results below are reused,
not new executions. Native-route FIN, reset and trust original counterparts,
other boundaries, load, MC/DC, independent review and acceptance remain open.


The [MI-003 active TCP FIN qualification](s05/DOH-CONNECTION-PROFILE.md#active-tcp-fin-during-an-incomplete-response)
at `89252587` adds 27 schedules and preserves the unpooled adapter's one-replay
policy. All 1,500 repeated DoH executions and 1,290 workspace tests pass, with
16 ignores; locked offline Rust 1.99.1 build, Clippy and formatting pass.
The [record](s05/doh-tcp-fin-89252587.json) retains the fixture-model failure,
its correction and a rejected no-FIN control. The
[fresh sequential comparison](s05/doh-reuse-original-comparison/current-89252587/README.md)
keeps the original/default/reuse counts at 1/4/2. Q033 stays open. Original FIN
counterparts, other close/write boundaries, MI-009 client FIN, broader lifecycle
variants, load, MC/DC, independent review and acceptance remain open.
At that recorded revision, all 29 registered campaigns required requalification.

The [MI-003 TLS 1.2 qualification](s05/DOH-CONNECTION-PROFILE.md#tls-12-stateful-and-stateless-resumption)
at `dd714f96` adds nineteen stateful/session-ticket/disabled-control schedules.
All 960 fixed-artifact DoH executions and 1,263 workspace tests pass, with
16 ignored checks; 140 additional fixed-artifact resource-counter executions
pass after sharing the proven UDP observer with that fixture. The failed
pre-fix resource receive lacks an error kind and remains unclassified;
locked offline Rust 1.99.1 build, Clippy and formatting pass.
The [record](s05/doh-tls12-resumption-dd714f96.json) preserves pre-merge results
and Q046/Q047 revision corrections with both questions open. The
[fresh sequential comparison](s05/doh-reuse-original-comparison/current-dd714f96/README.md)
retains frozen originals, counts of 1/4/2 and all 24 rejection controls.
Original lifecycle counterparts, the historical unclassified receive outcome,
remaining lifecycle variants, load, MC/DC, independent review and acceptance
remain open. All 29 registered campaigns require requalification.

The [MI-003 UDP observer correction](s05/DOH-CONNECTION-PROFILE.md#interrupted-udp-observations)
at `9962a029` fixes independently reproduced EINTR failures in the development
fixture without extending observation deadlines. Three real-socket controls
check interruption, late-packet rejection and queued data at expiry. All 580
fixed-artifact DoH test executions and 1,238 workspace tests passed, with 16
ignored. Build, all-target Clippy, formatting and Q046 checks pass. The
[fresh count comparison](s05/doh-reuse-original-comparison/current-9962a029/README.md)
retains frozen originals and counts of 1/4/2. The
[execution record](s05/doh-udp-observation-9962a029.json) keeps the older
unclassified receive outcome distinct. No campaign or slice acceptance advances.

The [MI-003 unpooled native recovery qualification](s05/DOH-CONNECTION-PROFILE.md#unpooled-native-reset-and-idle-close)
at `95232e6b` adds default/conditional/named route reset and idle-close schedules
with independent native socket ownership checks. All eleven schedules passed
220 fixed-artifact executions; all 1,235 workspace tests passed with 16 ignored.
Build, all-target Clippy, formatting and Q046 checks pass. The
[fresh count comparison](s05/doh-reuse-original-comparison/current-95232e6b/README.md)
preserves frozen originals and counts of 1/4/2. The
[execution record](s05/doh-native-unpooled-95232e6b.json) retains an earlier
intermittent no-reply assertion as an open reproduction gap, separate from
filesystem setup failures. No campaign or slice acceptance advances.

The [MI-003 TLS 1.3/native pooled-route qualification](s05/DOH-CONNECTION-PROFILE.md#tls-13-resumption-and-native-pooled-route-recovery)
at `d30a3e5b` passed 140 fixed-artifact executions across seven schedules.
It observes full/resumed handshakes, ticket-disabled controls, explicit CA
reload after resumption, and native pooled default/conditional/named reset
recovery with failure suppression and warm-cache publication. Both UDP
fallback guards have positive observer controls. All 1,231 workspace tests
passed with 16 ignored, plus build, all-target Clippy and formatting. Q046 and
six scope tests pass. The [execution record](s05/doh-native-resumption-d30a3e5b.json)
keeps the initial observer gap and corrected run separate. Original
reset/resumption counterparts, unpooled/TLS 1.2/ECS/cross-view variants,
matched load and independent review remain open; no campaign baseline advances.

The [fresh sequential DoH count comparison](s05/doh-reuse-original-comparison/current-d30a3e5b/README.md)
uses four new Rust processes and unchanged frozen original observations.
All 48 client replies and ownership checks pass; connections per process
remain 1/4/2 for original/default/reuse. The comparator and its 24 rejection
controls pass. This does not establish a performance advantage over the original.

The [shared reply checkpoint](material-improvements/REQUALIFICATION-CHECKPOINT.md#shared-reply-cache-at-7581a177)
records fresh Q046, DoH, cache admission, cache-state and adaptive health
results. The integrated forwarder still rejects the older runtime binding.
Earlier entries describe the revisions they name.

At the [reconciled `a390bd40` publication](material-improvements/REQUALIFICATION-CHECKPOINT.md#reconciled-doh-publication-at-a390bd40),
the DoH comparison still passes its current-source check and four comparator
test methods. Runtime and producer inputs match the recorded `80925c08`
qualification. Current registry freshness is three unchanged and 26 requiring
requalification: four incoming baselines detect the five new DoH development
files under their broader reference-tool scopes. No observed response mismatch
or new baseline approval is inferred from that source gap.

The [retry and route checkpoint](material-improvements/REQUALIFICATION-CHECKPOINT.md#retry-and-route-checks-at-6416ab61)
records seven passing checks on `6416ab61`. The [retry matrix](s05/waiter-retry-deadlines/README.md#twelve-second-worker-replay)
matched all 56 paired replies with the 12,000 ms worker default. Independent
review, the other campaigns and Q042 target-host qualification remain open.
Earlier results below apply to the revisions named in each entry.

The [MI-003 qualification at `80925c08`](s05/doh-reuse-original-comparison/current-80925c08/README.md)
preserves the original expectations below byte for byte and refreshes four
Rust processes after incoming API documentation changes. Counts remain
original/default/reuse = 1/4/2, with no warm POSTs, matching parsed client fields
and zero peer TLS owners after shutdown. Current documentation tests,
all-target Clippy, formatting, comparator controls and Q046 checks pass. The
full workspace run below remains bound to `aaf22e8c`; subsequent incoming Rust
edits are comments only and relocation of the optional ECS example. No
campaign baseline or review status advances.

The [MI-003 pinned-original connection comparison](s05/doh-reuse-original-comparison/README.md)
at `aaf22e8c` observes one original TLS connection across two configured client
groups, four for Rust default and two for Rust opt-in reuse. Two independent
processes per mode produce 48 matching parsed client replies and 24 cold POSTs;
warm reads add none, and peer TLS ownership reaches zero after shutdown.
The original shares a session across these groups; Rust retains per-view
separation. The comparator and 24 rejection controls pass. This is a sequential
functional comparison, with the count difference pending independent review.
Matched-load latency and remaining transport variants stay open; no campaign
baseline advances. The merged candidate passed all 1,223 workspace tests,
with 16 ignored, all-target Clippy and formatting. The incoming ECS example
changed the complete source snapshot; all six captures were repeated and all
29 registered campaign input sets now require requalification.

The [MI-003 request-write boundaries](s05/DOH-CONNECTION-PROFILE.md#resets-before-post-body-completion)
at `62763f96` verify reset retirement after headers with zero DATA and after
one flow-controlled body byte. Six reset/trust schedules passed 120
fixed-artifact executions, including 40 at the new boundaries. All 1,223
default workspace tests passed with 16 ignored checks, alongside build,
all-target Clippy and formatting. Q046's scoped-source check and five
regressions pass. The [execution record](s05/doh-request-write-boundaries-62763f96.json)
retains artifact identities and the corrected fixture's initial SETTINGS
ordering failure. Original counts, matched load, other socket-write failures,
immediate FIN, native/resumed TLS variants and independent review remain open.
No campaign baseline advances.

The [MI-003 POST-reset and trust-rotation schedules](s05/DOH-CONNECTION-PROFILE.md#post-resets-and-same-endpoint-trust-rotation)
at `4dfe8d36` passed 80 fixed-artifact schedule executions across 20 independent
test processes. They verify retirement after full-POST and incomplete-body
resets, same-endpoint CA reload, and queued reauthentication while old work
holds the endpoint slot. All 1,220 default workspace tests passed, with 16
ignored checks, alongside build, all-target Clippy and formatting. Q046's
scoped source check and five regressions pass. The [execution record](s05/doh-session-retirement-4dfe8d36.json)
preserves the source and artifact identities. Original counts, earlier
request-write/reset boundaries, TLS resumption/native variants, matched load
and independent review remain open; no campaign baseline advances.

The [MI-003 daemon DoH schedules](s05/DOH-CONNECTION-PROFILE.md#live-daemon-disconnect-reconnect-and-reload)
at `9ca2dcd5` passed 80 fixed-artifact schedule executions across 20 independent
test processes. They cover disconnect sharing, peer idle close, held route
reload and queued recovery. All 1,215 default workspace tests passed, with
16 ignored checks, alongside build, all-target Clippy and formatting. Q046's
scoped source check still passes; registered campaign baselines and the
pinned-original, race, load and independent-review gaps remain open.

The [MI-029 byte-pressure expiry sweep](s05/cache-maintenance-boundary-5ca9deca.md)
checks all 17 positions around the bounded scan. On merged `dev` at
`889f6ffc`, the resolver library passed 163 tests with one ignored, the daemon
forwarding integration binary passed 66 tests, formatting and all-target
Clippy passed, and Q046's scoped pair verifier still passes. The committed
campaign-input check remains 28 of 29 requiring requalification; these focused
checks do not advance a campaign baseline.

The [MI-003 live DoH pool trials](s05/DOH-CONNECTION-PROFILE.md#live-cancellation-and-peer-idle-close)
at `a8413e1b` passed all 40 cancellation/idle-close trials across 20 independent
test executions. The same candidate passed 1,209 default workspace tests,
workspace build, all-target Clippy and formatting. The two
[historical Q046 repeats](material-improvements/Q046-NATIVE-SOCKETS.md#recapture-after-live-doh-lifecycle-regressions)
at that revision passed with 13 mappings, 42 owner checkpoints and 43 candidate
plus 14 original rejection controls. The merged current Q046 publications use
the later [scoped-source pair at `2254d3c6`](material-improvements/Q046-NATIVE-SOCKETS.md#current-capture-at-2254d3c6).
Registered campaign baselines and independent review remain separate.

The [native follow-up refresh at `c2d4fbab`](s05/native-source-c2d4fbab/README.md)
passed all 19 native schedules, paired unsolicited ECS and signed-negative
validation. All 50 normalized publications passed digest checks and local
source-bound comparisons at runtime-equivalent `c072e303`; the signed-negative
artifact inputs rejected ten controls. Historical expectations and reports
remain intact. This separate refresh advances no registered campaign baseline;
28 of 29 campaigns still require requalification.

The [current forwarding repeats at `c05032b7`](material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay)
passed all 21 focused regressions. The registered adaptive-health checker
passed at `3c367b81` and its candidate-regression baseline advanced. With the
native route qualification below, 26 campaigns still require requalification;
original comparisons, matched load and independent review remain separate.

The [native route cohort at `532ac03a`](s05/native-route-pairs-532ac03a/README.md)
requalified cap-zero and unsolicited iterative ECS plus 360 minimized-denial
replies. Its focused registered replay passed at `f08c3edf`; only that campaign
baseline advanced. The later health repeat above further reduces the stale count.
The [later runtime job](material-improvements/CI-VERIFY-FE9CC279.md#runtime-follow-up-at-69e7d26a)
passed all stages before the final DNSCrypt interoperability diagnostic-reader
failure. That reader's correction passed a focused hosted real-peer repeat for both
suites over IPv4 and IPv6 twice. DNSCrypt decision evidence retains its
separate scope; its ordinary CI replay passed.

The [native socket extension](material-improvements/Q046-NATIVE-SOCKETS.md)
has a current schema-4 pair at `2254d3c6`. It retains 13 original mappings,
checks 42 native-owner checkpoints, and rejects 43 candidate plus 14 original
controls. Both captures bind to the same Rust 1.99.1 source and distinct
network namespaces. The resolver and listener deadlines match the pinned
original's 10,000 ms schedule; the held flight is released after 3,200 ms and
the rejoin wire matches. The Q046 verifier passes, and its five scope tests
plus 19 comparator tests passed. Independent review and broader ownership
remain open. The full [registered replay at `006b7133`](material-improvements/REQUALIFICATION-CHECKPOINT.md#full-registered-replay-at-006b7133)
rejected stale source bindings; no campaign baseline advanced. The later
[full replay at `889f6ffc`](material-improvements/replay-889f6ffc.json)
again ran all 29 checks: 26 rejected stale source or producer fingerprints,
S05 follow-ups retained 42 stale captures with archive checks passing, Q042
shared-host history passed unchanged, and Q042 target-host qualification
remained unqualified. No baseline advanced. At current tip `572efac9`, 28 of
29 campaign inputs still require requalification and one is unchanged; commits
after `889f6ffc` did not change registered campaign inputs.

At the preceding remote tip `27f3905a`, the hosted [native-cache capture]
(https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52458628093)
passed and retained its normalized admission and cache-state reports. The
hosted [Verify runtime job]
(https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52458627976)
passed its locked workspace tests and runtime checks, while its separate
evidence job stopped at the stale integrated-forwarder source binding. Q045
and Q046 passed before that stop. Neither hosted result advances the 28
campaign baselines requiring requalification.


Three of 29 campaigns passed the [replay at `143fba4d`](material-improvements/replay-143fba4d.json).
They cover the [native route collector](s05/native-route-pairs-90c79f6e/README.md),
adaptive health and Q042 shared-host history. Two Q046 test files
changed the pinned `crates` tree after the [27 passes at `5b3e8045`](material-improvements/replay-5b3e8045.json).
Twenty-four checks rejected earlier runtime snapshots. Of 43 S05 follow-ups,
one passed and 42 passed archive checks only. Q042 deployment still lacks
six input groups.

The [checkpoint](material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay)
records the affected builds and the separate Q045 and Q046 checks. The
[Q046 pair at `47a34919`](material-improvements/Q046-WARNING-FREE-REPLAY.md)
matched 13 fields and rejected 34 candidate and 14 original controls.
The candidate used a 2,900 ms iterative deadline and the original used
10,000 ms. Independent review remains open. See the [route checker and
collector measurements](s05/EVIDENCE-SYNERGIES.md#route-checker-and-collector)
for the cost of the evidence tooling.

The [registry](campaign-inputs.json) lists the inputs for each campaign.
An `exclude_inputs` entry may omit an incidental path covered by a broad
directory input. Explicit file inputs remain authoritative, and exclusions
must be unique literal paths under a declared input directory. Use exclusions
only for files that do not affect that campaign's runtime, observer or expected
results; campaign replay and its own checker remain separate evidence.
Run `python3 -B tools/reference/replay_campaigns.py --snapshot` to check a
fixed revision while the branch advances. Add `--jobs 2` through `--jobs 4`
to overlap independent checker processes. The default runs one campaign
at a time. Reports and diagnostics follow registry order. The two Q042
rows share one execution and retain separate qualification decisions.
Use
`python3 -B tools/reference/verify_s05_followups.py --signed-reference`
for the nine Q027 and Q040 checks. Omit the flag for all 45 follow-ups.
The [signed reference replay](s05/signed-original-e2446ad6/README.md)
records the nine checks against the `c1ee97d7` runtime.

## Post-reload evidence before the admission fix

The [checkpoint](material-improvements/REQUALIFICATION-CHECKPOINT.md)
records the post-reload replay against runtime `1029825c`. Of 28 registered
campaigns, 25 passed individual checks and one covers historical shared-host
performance. The combined [S05 follow-ups](../tools/reference/verify_s05_followups.py)
and Q042 deployment qualification remain open. Two [Q027 captures](s05/RESOLVER-STALE-REFERRAL.md#repeated-native-udp-observations)
reproduced the stale-referral result and recovery under both deadline orders.
Run `python3 -B tools/reference/evidence_freshness.py --committed-only`
to compare inputs with the registered baselines.

The [Q042 plan](performance/q042-qualification-plan.json) records six missing
input groups. Target hardware, an independent generator and absolute service
limits remain undecided. The [receiver trials](s15/q042-7212323b/README.md)
verified 325,350 replies across five shared-host series. The [equal-capacity
comparison](s03/udp-grouped64-evaluation/README.md) supports testing 64 queues
further on the synthetic adapter. The [dedicated reference
proposal](../tools/perf/Q042.md#prepare-a-dedicated-reference-comparison)
keeps its hardware and budget assumptions separate from deployment. Target performance and optional socket acceleration
remain unqualified.

The [integrated forwarder](s05/integrated-forwarder-1029825c/README.md)
passed 62 release tests and the signed, peer and observer checks.
The [caller deadline run](s05/waiter-deadlines-1029825c/report.json)
matched all 32 paired replies. The [retry and native library runs](s05/waiter-retry-deadlines-e4534fe5/README.md)
matched another 56 reply hashes and checked 26 library processes.
Upstream DO-bit differences remain open. The [Q040 controls](s05/denial-handoff/README.md)
now cover both NSEC3 iteration thresholds. Three differences and seven
scope gaps remain open. The [insecure-child control](s05/insecure-child-control/README.md)
checks complete iterative resolution separately from the bare referral.

The [Q046 comparison](material-improvements/q046-1029825c/candidate-resource-comparison.json)
is separate from the registry. All 13 mapped fields matched across two Rust
captures at `1029825c` and the retained original observations from `68857437`.
The comparator rejected 25 candidate and 14 original controls. Independent
review, unmeasured resource owners, decision coverage and S01 acceptance
remain open.

## Earlier verification results

The [replay history](PLAN-HISTORY.md) retains the earlier resolver, authority,
transport and comparison results moved out of the architecture and task guides.

At `ba9cdf55`, the [integrated verifier](../tools/reference/verify_evidence.py)
passed through S07 transfer checks, including **1,363 reference tests**.
All 18 [registered campaigns](campaign-inputs.json) and all 40
[additional S05 checks](s05/EVIDENCE-SYNERGIES.md#shared-setup-for-the-next-replay)
also passed separately. The [input check](../tools/reference/evidence_freshness.py)
reported no changed or missing campaign inputs after requalification.

The [signed comparison](s05/signed-original-90402015/README.md) verified
330 processes across the original denial and lifetime schedules, paired
alias and MX outages, and the Rust replay with a co-hosted authority.
All 192 signed lifetime replies matched with reporting on and off.

The [foreground admission replay](s05/background-87ce2fb2/README.md)
verified 24 isolated processes and 136 snapshots. In all eight mixed trials
a queued name and a retry completed while prefetch and refresh remained held.

At `faaa2a34`, the first run exhausted temporary space copying an S03 supplement.
The isolated test and the complete verifier then passed with a private,
disk-backed `TMPDIR`. All assertions and fixture digests stayed unchanged.

The [S03 inventory](s03/current-refresh-a7330b6f/README.md) accounts for
all 3,536 branch records. All 58 daemon profiles, 40 separate
[harness profiles](s03/receive-harness-a7330b6f/README.md) and 18 dependent
[feed profiles](s04/feed-status/README.md) replayed. Proposed condition
pairs still await independent review.

After the [signature-expiry correction](s05/denial-corpus-8564f04e/README.md),
the [forwarder](s05/integrated-forwarder-a7330b6f/README.md),
[nine companion campaigns](s05/RESOLVER-REPLAY-1024c3eb.md),
[native resolver](s05/NATIVE-REPLAY-A7330B6F.md) and
[DNSSEC interoperability](s05/DNSSEC-REPLAY-A7330B6F.md) checks passed.
The [six signed routes](s05/SIGNED-ROUTES-A7330B6F.md) and
[twelve ECS schedules](s05/ECS-ROUTE-REPLAY-A7330B6F.md) covered 33,284
paired replies. The [VM108 pressure trial](s15/vm108-cache-a7330b6f/README.md)
verified 557,056 replies and avoided 512 hot refetches.

These checks include recorded differences. The [S05 queue](s05/COMPATIBILITY-ADJUDICATION.md)
keeps the remaining case-specific evidence and independent decisions open.
Three signed schedules exercised 71 of 97 Q040 denial cases. The
current-source [ordinary denial replay](s05/denial-corpus-00567608/README.md)
repeats 77 frozen profiles in both orders with 154 fresh processes, 322
replies and 878 physical upstream queries. It adds no accepted corpus IDs;
Q040 review and scope gaps remain open. The current-source
[signed denial-bounds replay](s05/denial-bounds-a5d659c3/README.md) covers 36
profiles twice with 72 processes, 192 replies and 584 physical upstream
queries; independent Q040 review and remaining scope remain open. The
[paired signed-lifetime replay](s05/denial-lifetimes-f2f1054b/README.md)
requalifies all six profiles against the pinned baseline and current daemon
with 104 processes and 392 replies. Q040 review and scope remain open. The
[stale TTL and outage checks](s05/stale-ttl-d465cf5e/README.md) extend
the exact-expiration case and record 36 differences in 108 paired replies.
The current-source [signed stale TTL replay](s05/stale-ttl-f4326c09/README.md)
requalifies its 10 frozen profiles in both orders with 20 processes, 160
replies and 196 physical upstream queries. The other Q027 routes and review
remain open.
The current-source [unsigned stale TTL replay](s05/stale-ttl-dcc69050/README.md)
requalifies the 36-profile stock/observer matrix with 72 processes, 240 replies,
156 cache snapshots and the separately recorded 36 original/Rust differences.
Q027 route coverage and independent review remain open.
The current-source [default cache replay](s05/cache-default-72b2ad10/README.md)
adds 13 schedules and four literal UDP reuse captures across 80 daemons. The
[encrypted-padding regression](s05/encrypted-padding/README.md#current-source-release-regression)
passes twice against the new release stock build and verifies 16 replies. The
[current plain-retry comparison](s05/plain-retry-cache/README.md#current-source-replay-at-dd38c730)
adds eight isolated stock/observer processes and direct cache snapshots for
both client DO settings. The [current signed ECS matrix](s05/signed-ecs-current-d38f800a/README.md)
adds 512 replies and 256 observer snapshots, and the [current integrated authority pair](s05/integrated-current-e9f2c737/README.md)
adds two runs with 94 local-authority controls. The [current denial pair](s05/denial-current-fde05d41/README.md)
adds two current-source daemons. The [current private ECS route packages](s05/cache-signed-e9f2c737/README.md)
add 720 process identities across standard, TCP and additional routes. The
current [signed UDP and iterative cache packages](s05/cache-signed-4a6d7a9b/README.md)
add another 56 process identities. The aggregate archive-mode replay verifies
1,016 distinct daemons across these scopes. Stale source-bound cohorts keep the
aggregate count archive-qualified while current-source aggregate qualification
remains open. Independent review and S05 acceptance remain open.
The [current-source signed comparison cohort](s05/signed-original-f2f1054b/README.md)
requalifies the original-reference, shape and reporting-off integrated Q027/Q040
schedules with 334 total processes, 890 replies and 192 local-authority controls.
Historical archives remain separate, and independent review and scope gaps stay open.

The [zero-cap](s05/native-zero-coexistence/README.md) and
[signed UDP denial](s05/signed-zero-denial/README.md) schedules also have
separate repeats at `937718fd` and `8eb967d1`. The totals above count each
schedule once. New captures supersede the
[historical expiry assessment](s05/REPLY-EXPIRY-REQUALIFICATION-3D2DF51C.md).

### Earlier full verification

At `9226f9a0`, all 18 [registered campaigns](campaign-inputs.json)
and all 33 later S05 checks passed separately. The integrated verifier
passed through the S07 transfer checks, including 1,306 reference tests.
The [resolver replay](s05/RUNTIME-REPLAY-D91AAE8D.md),
[ECS route matrix](s05/ECS-ROUTE-REPLAY-D91AAE8D.md) and
[VM108 pressure comparison](s15/vm108-cache-d91aae8d/README.md)
use the runtime after the DNSSEC lifetime correction.
The [adjudication queue](s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness)
tracks remaining evidence and independent decisions.

The 18 campaigns at that revision covered [integrated forwarding](s05/integrated-forwarder-d91aae8d/README.md),
[nine resolver and authority comparisons](s05/RESOLVER-REPLAY-a0e0db54.md),
[five transport checks](s03/current-refresh-d91aae8d/README.md) and
[three transport harnesses](s03/receive-harness-d91aae8d/README.md).
The [older transport inventory](s03/current-refresh-13a8b0b8/README.md)
and [feed report](s04/feed-status/decisions-13a8b0b8.json) passed on the
`45e0ce2d` candidate. Those reports and the [VM108 cache replay](s15/vm108-cache-608c18b5/README.md)
retain their earlier runtime identities.

## Requalification after the ECS fix

At the `30517c65` snapshot, all 17 registered campaigns passed their
individual checks: the registry tracked fifteen shared campaigns and two
standalone harnesses. The registry later expanded to 18 campaigns. Each capture
retains its producer identity.
[Additional S05 replays](s05/RUNTIME-REPLAY-06127C1F.md) cover stale
referrals, ECS, iterative negative responses and DNSSEC peers. The
[adjudication queue](s05/COMPATIBILITY-ADJUDICATION.md) remains open.

Both [DNSCrypt release profiles](dnscrypt/REVIEW.md#decision-replay-at-30517c65)
passed clean replay and source checks. The [full verifier](../tools/reference/verify_evidence.py)
initially rejected the older default-feature cache schedules. With the
[default-feature](s05/cache-default-06127c1f/README.md) and
[signed UDP](s05/cache-signed-06127c1f/README.md) replays it passed the
cache checks and stopped at the historical VM108 mixed-TTL report.
Use `d0ce118c` to replay the checks on the matching runtime. The 17
registered checks covered only part of the integrated evidence.

## Source checks at `3500eb13`

The [input report](../tools/reference/evidence_freshness.py) flagged 15 of
17 [registered campaigns](campaign-inputs.json) against the older
`f698fba4` and `a3b4dec1` baselines. Only the [UDP receive](s03/receive-harness-1e53ee8f/README.md)
and [egress/TLS](s03/release-harness-06127c1f/README.md) harnesses had
unchanged inputs. The report compares paths and cannot establish whether
a later capture passed.

The [integrated verifier](../tools/reference/verify_evidence.py) checked
both [Q045 comparisons](s03/Q045-REVIEW-HANDOFF.md), the [integrated forwarder](s05/integrated-forwarder-06127c1f/README.md),
the [transport inventory and profiles](s03/current-refresh-06127c1f/README.md),
both harnesses and the [nine resolver and authority campaigns](s05/RESOLVER-REPLAY-74d2b654.md).
These replays used the corrected ECS runtime.

The verifier then stopped at the [S04 policy decisions](../tools/reference/verify_policy_decisions.py).
All four [decision records](s04/current/) bind an older `Cargo.lock`.
The [CNAME guard](s04/current/cname-guard-decisions.json) also binds a changed
`crates/tdns-engine/src/lib.rs`. Later checks did not run in that invocation.
The [subsequent policy and feed replay](s04/policy-accf4b56/README.md)
passed 13 policy pairs and four release feed pairs on matching inputs.
Both [DNSCrypt profiles](dnscrypt/DECISIONS.md) failed their separate
input freshness check.

See the [shared replay plan](s05/EVIDENCE-SYNERGIES.md#shared-setup-for-the-next-replay)
for work that can reuse the same setup across slices.
The [S00–S04 revalidation](S00-S04-REVALIDATION.md) and
[S03 operational follow-up](s03/OPERATIONAL-FOLLOWUP-2026-12-24.md)
describe earlier builds.

## Review by scope

| Scope | Entry point | Review status |
| --- | --- | --- |
| S00 | [Reference and TTL](s00/review-2026-12-15/ACCEPTANCE.md) | Accepted for the recorded scope. |
| S01 | [Scoped acceptance](s01/ACCEPTANCE.md), [workspace review](s01/REVIEW.md), [Q046 ownership](material-improvements/Q046-NATIVE-SOCKETS.md#current-schema-7-pair), [live shutdown map](material-improvements/Q046-NATIVE-SOCKETS.md#live-shutdown-drain) | Accepted for the original S01 scope after the review concluded; Q046 remains open. The configured-route pair binds to `49bf250a` and passes both retained-original comparisons. The DNSCrypt lifecycle pair binds to `dd88e4da` and passes its current-source verifier and the [campaign replay at `69db1787`](material-improvements/replay-q046-dnscrypt-69db1787.json); original counters remain unavailable. The current shutdown profile binds to `dd88e4da`; raw-profile replay, offline manifest verification, and the [campaign replay at `69db1787`](material-improvements/replay-q046-quiescence-release-69db1787.json) pass. Six daemon shutdown sites have true and false observations for general resolver work and native upstream sockets. The supplemental forwarder profile observes false and true outcomes and both deadline outcomes with active work. The [historical native-method source-scope record](material-improvements/q046-native-quiescence-native-scope.json) is not current replay evidence because its instrumented binary is absent and its Cargo flag environment was omitted. The [integrated profile](material-improvements/q046-native-quiescence-integrated.json) maps five cases to one resolver occurrence and preserves three candidate branch pairs; raw-profile replay passes and rejects nine controls. LLVM emitted no MC/DC records; pairs await independent review and receive no MC/DC credit. |
| S02 | [Codecs](s02/ACCEPTANCE.md) | Accepted for the recorded scope. |
| S03 | [Transport review](s03/EXIT.md), [Q045 handoff](s03/Q045-REVIEW-HANDOFF.md), [release inventory](#selected-reports) | Open. Q045, independent pair review and the release MC/DC denominator remain unresolved. |
| S04 | [Policy review](s04/REVIEW-02.md), [feed publication](s04/FEED-PUBLICATION.md), [feed replay](s04/feed-status/README.md) | Open. Four proposed pairs, Q047 and the internal per-feed clock still need review or evidence. |
| S05 | [Historical reviews](s05/EXIT.md#additional-historical-records), [integrated forwarding](#selected-reports), [stale refresh](material-improvements/README.md#ecs-stale-refresh-at-79e55d3b), [DNSSEC](s05/PQ-DNSSEC-READINESS.md) | Open. The [adjudication queue](s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness) separates missing evidence from independent decisions. |
| S06 | [Authority review](s06/EXIT.md), [routing and referrals](#selected-reports), [live handoff](s06/authority-handoff/README.md) | Open for integration, authority views (Q048) and online publication (Q049). Earlier acceptance covers the original subset. |
| S07 | [UPDATE permissions](s07/UPDATE-PERMISSION.md), [zone transfers](s07/ZONE-TRANSFER.md) | Partial original-server observations. Q038 remains open. |
| S15 | [Cross-transport warm-cache campaign](s15/warm-cache-multitransport-915263b8/README.md), [dispatcher replay](s15/warm-cache-reload-requalification-6c835171/README.md), [two-view UDP gate](s15/warm-cache-bb474db3/README.md), [VM108 mixed-TTL replay](#selected-reports), [refactor replay](s15/q042-fd337d68/README.md#warm-cache-repeat-at-a6f57f7d) | Candidate `915263b8` and the `6c835171` dispatcher each verify two runs of 1,600 timed samples across TCP, DoT, DoH/2 and DoQ, both views and positive/NXDOMAIN answers; all timed peer deltas are zero and both injected-query controls are rejected. The refactor replay at `a6f57f7d` added 4,000 samples across all five transports including UDP. Q042, independent review and S15 acceptance remain open. The [earlier VM108 run](s15/vm108-cache-a7330b6f/README.md) remains historical. |
| Optional DNSCrypt | [Review](dnscrypt/REVIEW.md), [decision records](dnscrypt/DECISIONS.md) | Both release profiles passed [independent replay](dnscrypt/DECISIONS.md#administration-source-refresh-at-ee75756b) and source checks. Review remains open. |

The [UDP reply trials](s03/udp-reply-evaluation/README.md) and
[concurrent receive trials](s03/udp-reply-evaluation/CONCURRENT.md) support
retaining the existing daemon path. For Q027 and Q043, see the [scoped denial history](s05/RESOLVER-STALE-ZERO-DENIAL.md)
and [IPv6 encrypted denials](s05/ipv6-encrypted-zero-denial/README.md).
For Q043, the [S05 campaign summary](s05/EVIDENCE-SYNERGIES.md) links the
route and cache checks, including [source-zero coexistence and independent
expiry across views](s05/source-zero-views/README.md). The adjudication
queue tracks remaining evidence separately from reviewer decisions.

## Offline verification

The [S03 selector](s03/current-cohort.json) selects a complete cohort without
changing source-bound collector code. All ten owning files must exist before
selection; their verifiers still check content, provenance and current-source
bindings. Changing selection requires replay of the seven registered input
sets that include it. See [selected reports](#selected-reports) for the inventory.

The S03 UDP destination release check needs 14 local files from the
[recorded build](s03/udp-destination-daemon-current.json). Keep the build
log, release binary and each of the four profiles with its stdout and
stderr under their recorded paths outside Git. A clean checkout alone
lacks these files. From the checkout holding the artifacts, use
`python3 -B tools/reference/replay_campaigns.py --snapshot --jobs 4`.
The runner copies only the listed files into a temporary worktree, then
the verifier checks their hashes and the pinned nightly toolchain. See the
[release replay](s03/UDP-DEST-SITE-INVENTORY.md#current-source-release-requalification).
Missing artifacts leave this check unverified.

To publish a replay, retain the full JSON output from a clean run as
`material-improvements/replay-<short-commit>.json` under this directory.
Review every result, including nonzero exits, and update the
`published replay` marker in the [checkpoint](material-improvements/REQUALIFICATION-CHECKPOINT.md).
After changing that marker, a selection or the registry, run
`python3 -B tools/reference/evidence_index.py --write` with the reference
dependencies installed. Review the generated summaries and record any
failures and retries separately. Run the same command without `--write`
to check for drift. The migration plan checker validates local links.

Run each command from a clean checkout with full Git history. Omit
`--committed-only` to include local changes. The first command checks the
registered input paths. The second verifies recorded outcomes and runs
the reference tests if it reaches that stage.

```sh
python3 -B tools/reference/evidence_freshness.py --committed-only
python3 -B tools/reference/verify_evidence.py
```

If verification stops early, run only the checks needed for diagnosis.
The following commands also work independently. Running them separately
does not clear an earlier failure.

```sh
python3 -B tools/reference/verify_s03_receive_harness.py
python3 -B tools/reference/verify_integrated_forwarder.py
python3 -B tools/reference/verify_s05_followups.py
python3 -B tools/reference/verify_native_source_refresh.py
PYTHONPATH=tools/reference python3 -B -m unittest discover -s tools/reference
```

The standalone S05 verifier uses up to three worker processes and reports
checks in registry order. If worker creation runs out of storage for
semaphores, it reports the error and runs serially. It never retries work
after the pool starts. Use `--jobs 1` to limit memory use or CPU contention.
Add `--signed-reference` to check only the nine signed Q027 and Q040 schedules.
The integrated verifier and `--jobs 1` run serially.

The S05 verifier checks the candidate first. If a valid capture belongs to a
different runtime, it prints `STALE` and runs that checker's archived controls.
`ARCHIVE PASS` applies only to those controls, which can use earlier reports
and cover fewer cases. Only `PASS` counts toward the candidate. The standalone
command exits 3 when only requalification remains, 1 on a failed check and
0 when all candidate checks pass. The campaign runner reports exit 3 as
`requalification_required` and keeps the campaign open. The integrated
verifier continues past stale captures and rejects the incomplete suite.

Check the optional DNSCrypt configuration separately. The [release replay](dnscrypt/DECISIONS.md#administration-source-refresh-at-ee75756b)
requires a separate build.

```sh
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
python3 -B tools/decision-coverage/dnscrypt.py --freshness
python3 -B tools/transport/dnscrypt/paired.py evidence/dnscrypt/paired.json --check
```

The [reference checker tests](s03/EVIDENCE-QUALIFICATION.md) exercise archived
reports and rejection of changed inputs. Passing these tests alone leaves
runtime qualification open.

The [verifier](../tools/reference/verify_evidence.py) checks historical
records against their captured revisions and selected replays against the
checked-out sources. It also checks the [deviation register](../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
A successful check leaves independent review and slice acceptance separate.

For new captures follow the [reference guide](../tools/reference/README.md)
and [verification protocol](../technitiumdns-rs/Technitium-Rust-Architecture.md#6-behavioural-verification).
Keep raw traces, binaries and private configuration outside Git. Preserve
frozen original expectations and publish reviewed synthetic reports in a
new revision-specific location.
