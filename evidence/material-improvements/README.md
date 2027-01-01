# Material improvement implementation evidence

Use the [requalification checkpoint](REQUALIFICATION-CHECKPOINT.md) for
runtime applicability and the [selected reports](../README.md#selected-reports)
for the registered producers. The [earlier HTTP retry](REQUALIFICATION-CHECKPOINT.md#schema-seven-reconciliation-and-schema-six-http-retry)
retains 72 HTTP/2 and HTTP/3 daemon processes and 36 raw reconstructions on
the schema-6 runtime.

The [Q046 ownership report](Q046-NATIVE-SOCKETS.md#current-schema-7-pair)
separates configured-route observations from the feature-enabled DNSCrypt
lifecycle. The latter attributes Linux listener sockets to the daemon.
The [current-source quiescence map](q046-native-quiescence-release-b98191ba.json)
refreshes the three candidate native-socket condition pairs and shutdown-site
coordinates; active shutdown outcomes and independent MC/DC review remain open.
[QUIC functional tests](Q046-QUIC-SOCKETS.md) cover selected listener and
managed DoQ sockets. The [opt-in persistent cache](../s05/MI-039-PERSISTENT-CACHE.md)
has its own budget and usage sample.

The [Q046 source fingerprint](../../tools/reference/q046_source_scope.py) uses
batched Git reads and skips owner projections when capture, current `HEAD`, and
worktree bytes are identical. Its regression tests verify the unchanged fast
path and project only changed owners. The historical ECS threshold projection
remains bound to its reviewed owner and recipe; new cache implementations do not
inherit that exception. See the [fingerprinting record](Q046-NATIVE-SOCKETS.md#stable-source-fingerprinting)
and the [archived prior pair](q046-bb7b3d53/README.md).

The original implementation series began at `9a58c9bb`. The [implementation tracker](../../technitiumdns-rs/Technitium-Material-Improvements.md) describes the completed scope and all remaining recommendations. Tests use synthetic inputs, local stores and loopback sockets. No production service, DHCP segment or cluster is exercised.

| Case | Implementation | Regression and observation |
|---|---|---|
| S00-BUILD-001, S01-EVIDENCE-001 | tools/reference/evidence_freshness.py | [Regression tests](../../tools/reference/test_evidence_freshness.py) check tracked archives, shared inputs, verifier sources, worktree edits, ignored Cargo configuration and literal paths. The [registered campaigns](../README.md#selected-reports) include DNSCrypt ownership. The configured-route Q046 verifier and additional Q045 checks run separately. |
| S05-SHARING-001 | `crates/tdnsd/src/dns.rs` reserves bounded response time for eligible shared lookups. | [Response-margin follow-up](../s05/SHARED-WAITER-RESPONSE-MARGIN.md): process, multi-target, one-second admission and encrypted-sharing cases pass with the original 1,000 ms input schedule. Original EDE completion timing remains unmeasured; independent review is pending. |
| S01-RESOURCE-001 | Native, explicit-peer and DNSCrypt resource monitors and daemon reports | The [schema-7 Q046 pair](Q046-NATIVE-SOCKETS.md) retains 13 original mappings, 26 candidate-only owner fields and 42 checkpoints per capture. Its bounded iterative lifecycle matches the original 10,000 ms deadline and holds the A flight for 3,200–3,299 ms before UDP rejoin and shutdown. Direct explicit-peer UDP measures one owner while held and zero after release; TCP fallback ownership has a separate regression. The current-source shutdown profile records pre-signal active ownership, final zero native owners, and both outcomes for general resolver work and native upstream sockets. A supplemental isolated profile observes both forwarder-monitor outcomes and both deadline outcomes with active forwarder work; its final sample remains active after the bounded wait. The daemon-only shutdown binary does not instrument the internal native snapshot conditions. The historical [source-scoped native-method record](q046-native-quiescence-native-scope.json) is not current replay evidence: its original binary is absent and it omitted Cargo environment provenance. The [current integrated all-crate profile](q046-native-quiescence-integrated.json) at `7d43758b` maps five cases to one resolver occurrence; raw-profile replay passes and rejects six controls, and the registered campaign is configured for clean-snapshot replay using digest-bound local artifacts; its first end-to-end replay is pending. LLVM emitted no MC/DC records. Independent review, other resource owners and S01 acceptance remain open. The pinned original has no DNSCrypt support, so DNSCrypt-specific counters have no original counterpart; the [source-level gap](dnscrypt-original-support-gap.md) is not measured zero usage. Original defaults, equivalent socket-owner gauges, process-wide attribution, signed-load cache residency, broader QUIC coverage and complete owner accounting remain open. |
| S02-DECODE-001 | Existing private record codecs | Seeded property test generates 10,000 ANAME/FWD/APP examples and checks fields and encoded bytes after decode/re-encode. This adds property evidence, without an additional original capture. |
| S04-LISTS-001 | ManagedFeed configuration generations | Held HTTP regressions cover URL replacement and A-to-B-to-A, parser replacement, and disable/re-enable during a response. They check stale-response rejection, parser-specific recovery, accepted validators and no peer request while disabled. The [original management workflow](../s04/FEED-PUBLICATION.md#url-edits-during-a-held-download) measured URL edits only; its API has no equivalent per-feed parser or enabled-state controls. Those new cases are candidate-only evidence. The [scoped Q047 review](../s04/Q047-DEVIATION-DISPOSITION-REVIEW.md) approves only the two measured manual URL schedules; Q047 remains open for S09 group/edit/removal/durability transactions and full-scope independent review. |
| S06-LOCAL-001/002 | Snapshot authoritative views and daemon lookup | Longest-prefix selection is invariant to input order for IPv4/IPv6. Mapped clients share IPv4 selection. An empty view does not fall back to default authority. Real daemon UDP clients receive distinct default and scoped answers. |
| S06-PUBLISH-001/002 | View-aware Store publication and opt-in online control | Tests pin old snapshots, reject regressed serials and stale preview identity, verify restart recovery, and require scoped removal names. The real daemon keeps serving during a partial control frame and preview, rejects wrong digest/base, publishes the reviewed answer and recovers after restart. |

The earlier S05 integration evidence retains its original source. The [integrated qualification at 24c7c879](../s05/integrated-forwarder-24c7c879/README.md) matched the runtime then tested and the frozen expectations. The [fresh transport cohort](../s03/current-refresh-875966b3/README.md) repeats the inventory, 11 candidate pairs and 16 two-interface replies without transferring accepted coverage. The freshness report identifies other changed campaigns and does not rewrite archived results or expected packets.

The first default workspace run failed the existing future-signature ECS test at its one-second peer deadline under shared-host load. Its isolated rerun passed. The two-thread workspace run then exposed extra diagnostic frames appended to the established signal output. Consolidated resource reporting is now opt-in with `--resource-report`. The existing counter collectors and a new running/shutdown report test verify the correction.

## Verification after the dev reconciliation

The tested candidate at `875966b3` includes published dev at `4d2ce223`. The
subsequent merge at `aa2e2cfa` includes published dev at `d56bda62` and changes
none of the measured runtime inputs. Its new Q045 original comparison remains
separate from this candidate's transport evidence. The measured
runtime inputs match the fresh integrated build and capture revisions above.
The locked Rust 1.99.1 default workspace suite passes: **1,072 passed, 16
ignored**, across 94 result summaries including documentation tests. It ran
with one test thread, incremental compilation disabled and development debug
information disabled. Formatting and API-plan consistency pass; the API check
covers 287 pairs and skips the optional client/upstream source comparisons.
Twelve freshness/deviation tests and 84 integrated/transport evidence tests pass.
The optional DNSCrypt daemon suite passes **168 tests, four ignored**. Strict
all-feature workspace Clippy passes with `-D warnings`.

An initial reconciled-candidate workspace run failed the client-fairness
snapshot header assertion (two fields observed, three expected). A capture
build was using the same target directory and could replace the daemon path
while tests ran. The same test passed both alone and under workspace feature
unification. The capture now uses a separate build target and frozen image;
the full stable-target rerun passes. The failed run is retained outside Git
and excluded from pass claims. No production behavior was changed for this
verification setup issue.

Raw audits reconstruct all ten admission profiles, twelve listener profiles
and thirty-six HTTP physical profiles against the new instrumented image.
The full evidence verifier passes the integrated and current S03 groups, then
rejects the older retry-deadline runtime snapshot. Fresh [native waiter](../s05/native-waiter-lifecycle-material-refresh/README.md)
and [paired caller-deadline](../s05/waiter-deadlines-material-refresh/README.md)
campaigns now pass all 26 and 32 profiles respectively, including raw audits.
Sixty-six waiter/freshness rejection tests pass. The campaign registry covers
fifteen current-source entry points; it remains separate from execution and
approval credit.

## Further qualification at eebb4332

The following captures use the same measured runtime as the checks above,
with separately pinned producers, unchanged reference expectations and raw
audits. Every preceding group retains its original digest and source scope.

| Campaign | Observed result |
|---|---|
| [Default retry deadlines](../s05/waiter-retry-deadlines-material-refresh/README.md) | 56 profiles and 56 matching paired replies; 18 recorded upstream DO differences remain visible. |
| [DoQ views](../s05/doq-views-material-refresh/README.md) | Eight fresh daemon profiles and the unchanged-driver control pass. |
| [Cache maintenance](../s05/cache-maintenance-material-refresh/README.md) | Two daemon and six library executions pass. |
| [Native routing/referrals](../s06/native-integration-material-refresh/README.md) | 38 daemons and 450 client replies match frozen expectations. |
| [Forwarding index](../s05/forwarding-index-material-refresh/README.md) | The fourteen-process original gate and ten candidate runs pass comparison and raw audit. |
| [Cache admission](../s05/admission-cache-material-refresh/README.md) | Eight positive/negative stock/observer executions pass. |
| [Cache state](../s05/cache-state-material-refresh/README.md) | All thirteen suites pass: 52 executions, 72 daemons and 108 publication snapshots. |

The follow-up rejection suites pass 81 tests, with five additional cache-state
and five forwarding-index tests passing separately. The main verifier passes
all fifteen refreshed entry points on this runtime. It then finds two older
S03 issues. A tracked historical checker-run manifest was incorrectly treated
as an unknown transport report. Its explicit archive check now pins its exact
bytes, recorded runtime and 85 tool-source hashes at the actual producer,
without current-runtime or approval credit; three rejection tests pass. The
next guard rejects the old release-profile source hash for
`crates/tdns-transport/src/egress.rs`. No source guard is bypassed and no old
coverage pair receives current credit.

While these captures ran, dev advanced through `6ab07300` with ordinary DNSSEC
denial corrections and regression changes. Those runtime inputs differ. The
results above remain evidence for their recorded snapshot and do not qualify
the combined latest runtime. Reconciliation and further verification remain
open; none of S01, S03–S06 or the pending deviations is accepted by this record.

## Combined candidate at f698fba4

The branch now includes dev through `6ab07300`. On this combined runtime,
the locked Rust 1.99.1 workspace suite passes **1,083 tests, sixteen ignored**,
and the focused ordinary-denial regression suite passes eleven tests. The
optional DNSCrypt daemon suite passes **168 tests, four ignored**. Strict
all-feature workspace Clippy, workspace build, formatting and the API-plan
check pass. No host default toolchain or production service was changed.

The [new integrated qualification](../s05/integrated-forwarder-f698fba4/README.md)
passes 94 authority controls, 512 signed ECS replies, 256 cache selections,
sixteen denial publications and all 57 release forwarding tests. The
[new scoped transport cohort](../s03/current-refresh-f698fba4/README.md) repeats
its eleven candidate pairs and sixteen ordinary two-interface replies, with
all 58 raw profiles reconstructed. Eighty-seven focused integration/transport
tests pass. Fresh [native waiter](../s05/native-waiter-lifecycle-f698fba4/README.md)
and [paired deadline](../s05/waiter-deadlines-f698fba4/README.md) campaigns pass
26 and 32 profiles with raw audits; fifty waiter/planning tests pass.

Capture producer `a3b4dec1` has the same measured runtime inputs. Its remaining
campaigns now pass their source-bound comparisons and raw audits:

| Campaign | Observed result |
|---|---|
| [Retry deadlines](../s05/waiter-retry-deadlines-f698fba4/README.md) | 56 profiles and matching paired replies, zero TTL delta; eighteen recorded upstream DO differences. |
| [DoQ views](../s05/doq-views-f698fba4/README.md) | Eight fresh daemon profiles and the unchanged-driver control. |
| [Cache maintenance](../s05/cache-maintenance-f698fba4/README.md) | Two daemon and six library executions. |
| [Routing/referrals](../s06/native-integration-f698fba4/README.md) | 38 daemons and 450 replies against frozen expectations. |
| [Cache admission](../s05/admission-cache-f698fba4/README.md) | Eight stock/observer executions. |
| [Cache state](../s05/cache-state-f698fba4/README.md) | Thirteen suites, 52 executions, 72 daemons and 108 publication snapshots. |
| [Forwarding index](../s05/forwarding-index-f698fba4/README.md) | Fourteen original processes before ten candidate runs. |

The six follow-up rejection suites pass 86 tests; the forwarding-index suites
pass seventeen tests and the freshness reporter passes nine. Each superseded report
retains its immutable digest and recorded source scope. These results belong
to the measured runtime through dev `6ab07300`; later ingress changes on dev
require their own freshness assessment. Older S03 release-profile guards, independent
compatibility decisions, release condition coverage and S05/S06 acceptance
remain open. S07 has not started.

No new measured MC/DC pairs or slice acceptance are claimed. The original observation for concurrent management edits, native authority views and local online review remains an explicit evidence gap. Independent compatibility review remains pending.

## Release-harness source refresh

The [source-bound egress/TLS harness](../s03/release-harness-e2918637/README.md)
repeats all four cases in two independent optimized nightly builds at
`e2918637`. All eight raw profiles reconstruct and both runs reject seven
controls. The current report records `egress.rs` hash `07136d5d…`; the older
`e5103d71…` hash remains bound to its original publication. The follow-up
verifier requires the new current qualification before checking that older
release-profile report as archived evidence. Other historical scope guards
remain enabled. No daemon release or accepted condition-coverage credit is
transferred. The freshness registry now covers sixteen current-source entry
points.

## Ingress reconciliation and receive harness

The merge at `778e2c6f` incorporates dev `67c47cd1`, including the canonical-peer
condition refactor and its three passing focused tests. Runtime snapshots for
the preceding qualification remain historical after this ingress change.
The archived receive harness at `fe9b24ed` [passed](../s03/receive-harness-fe9b24ed/README.md)
twelve isolated executions in two freshly compiled builds, with two candidate
condition pairs, seven rejected controls per build and complete raw audits.
Ten receive-harness tests pass. No earlier pair receives current credit.

The first locked workspace attempt exhausted the task's memory-backed build
directory during compilation. A completed task-only build cache was cleaned
after its frozen images were confirmed retained. The corrected run uses the
same source, test expectations and single-threaded test configuration; its
result remains separate from the excluded incomplete attempt. Remaining
runtime campaigns and older transport scopes still require qualification.

The retry passes **1,086 tests, sixteen ignored**, across 95 result summaries.
Formatting and API-plan checks pass; the API check covers 287 pairs and skips
the optional upstream/client-source comparisons. The receive/archive/freshness
suite passes 53 tests with the reduced archive fixture. The completed MSRV test
executable hashes and default daemon are retained outside Git; retiring 83
completed test executables recovered 861 MiB without changing source or tests.
Dev later advanced to `b044931f` with additional denial work. Those incoming
changes have been inspected but are not part of this tested runtime.

## Explicit-peer resource accounting

The merge at `aeddce76` incorporates dev through `b044931f`, retaining the
material scope rows and the updated ordinary-denial scope. Its focused
`fixture-roots` denial suite passes seventeen regressions. Earlier runtime
campaigns retain their original scope and require current-source qualification.

The S01 extension adds the explicit-peer monitor described in the
[implementation tracker](../../technitiumdns-rs/Technitium-Material-Improvements.md#feed-configuration-and-resource-diagnostics).
Three library regressions pass for shared capacity domains, unavailable busy
collections and socket-pool release. The isolated daemon counter suite passes five
tests, including a real held UDP exchange with two callers, one cache entry,
no extra warm peer work and quiescent shutdown. A held-worker shutdown control
reports remaining ownership instead of a false zero. A before/after probe in
isolated loopback namespaces observes zero explicit-peer frames from the
pre-extension Rust daemon and two from the candidate (running and shutdown).
The historical Q046 comparison paired two
pinned-original captures and two Rust captures. Schema 3 preserved the
13 configured-route mappings and adds an isolated iterative root-to-leaf
schedule. It checks the candidate's exact five minimized NS names, terminal A
hold, disconnected TCP callers, UDP rejoin, warm reuse and shutdown. The
candidate and original comparators reject 31 and 14 controls respectively.
The original observer correction places its iterative retry before release.
The candidate deadline remains shorter than the original's. Independent review
remains pending. Existing ordinary transport/native counter collectors also pass.


## Resource-monitor verification and evidence reconciliation

The runtime at `47b090ba` includes the explicit-peer resource monitor and dev
through `bf890482`. Its locked Rust 1.99.1 workspace suite passes **1,097 tests,
sixteen ignored**, across 95 result summaries. The full DNSCrypt-enabled daemon
package passes **170 tests, four ignored**. The `fixture-roots` ordinary-denial
suite passes seventeen tests. Strict workspace Clippy with all targets and
features (`-D warnings`), the locked workspace build, formatting and the API-plan
check pass. The API check covers 287 pairs; optional upstream/client-source
comparisons were not run.

Reconciliation through dev `1f5527c5` changes no runtime inputs relative to that
verified candidate. It preserves the material, accounting and `f698fba4`
archives and their original digest pins while selecting the newer upstream
cohorts. The merged forwarder checker requires schema 2, complete typed project
artifact receipts and every baseline and adaptive regression, and permits
additional executed regressions. Legacy name-only peer artifact lists remain
checked when present. Every supplied build input remains bound to its producer
and checkout; independent expected observations remain immutable.

The focused archive, waiter, freshness, resource-evidence and register suite
passes **123 tests**. At the actual historical producer checkout, the merged
forwarder validator accepts its recorded schema-2 receipt and rejects **fifteen
metadata controls**, including missing artifacts, false rebuild identities and
removed baseline/adaptive regressions. That historical check grants no current
runtime qualification. All five integrated trial groups retain their exact
pins and recorded runtime identities. All five forwarding-index groups also validate their pins and ten recorded
runs per group; its twelve case tests pass. Its current-source guard rejects
the older runtime receipt. The registers contain 107 deviations and 91 S05
engineering dispositions; pending decisions remain pending.

The scoped `egress.rs` hash is still
`07136d5da2c5b01ca358ef3b70a6a1d80313bbf20eabf63f011bfb65996f313e`.
The recorded egress/TLS harness validates its eight repeated executions against
its captured source. The complete runtime has since changed: current-source
checks for integrated forwarding, S03 inventory, HTTP, listeners and the
release harness correctly reject the stale receipts. The full evidence gate
therefore remains open. Fresh captures, independent compatibility decisions,
condition coverage and the remaining material recommendations are still
required; this publication grants no slice acceptance.

## Current egress and TLS harness refresh

Two fresh optimized release-profile harness builds now bind the four frozen
egress deadline and TLS-policy cases to runtime `8f28c25d`. Raw profile
reconstruction passes for all eight executions, all seven negative controls
are rejected, and the complete-runtime/source guards pass. Both builds record
the same current `egress.rs` digest `07136d5d…`; their binaries, certificates
and profiles are independent. The focused release-harness suite passes ten
tests. This closes the current qualification for this isolated S03 harness
only. Other runtime campaigns, including integrated forwarding, remain stale
and the full evidence verifier still rejects the older integrated-forwarder
receipt. No accepted MC/DC pair, complete denominator or independent review is
claimed. See [the current harness record](../s03/release-harness-8f28c25d/README.md).


## Managed upstream connection ownership

The next S01 increment exposes the existing shared connection-budget counters
without adding instrumentation to connection acquisition or release. Both
resolver monitors retain the budget and its registry, without retaining DoT,
DoH or DoQ pools. Snapshots report configured aggregate capacity, reserved
seats, claimed owners, global waiters and retirement, plus aggregate endpoint
capacity and ownership. Cloned views and canonical endpoint aliases share one
registered domain. A busy or poisoned registry is unavailable; sampling does
not wait, prune the registry or change reuse. Idle connections and draining
endpoints prevent a quiescence claim even when resolver work is complete.

These are independently sampled capacity counters, not physical socket counts.
A peer reservation can belong to a caller waiting for aggregate capacity.
Reports label the scope `socket_scope=project_managed` and expose
`other_upstream_connections=unavailable`. Default Hickory pooling and other
unbudgeted upstream paths remain unmeasured, as do future application owners.
No process-wide socket reconciliation is claimed.

Ten focused library tests cover endpoint and global waits,
cancellation, cloned permits, canonical aliases, retirement, unavailable
registries, non-mutating samples and pool release. The native sampler also returns
unavailable flights/cache/failure fields under a held or poisoned state lock,
while retaining separately sampled permits and managed connection counts. The
previous sampler used a blocking state lock; a replay against its old executable
was not captured, so the exact prior stall remains a reproduction gap.
Twelve daemon tests pass across the connection-pool and transport-counter suites. The new daemon case
uses five real encrypted peer configurations: explicit DoT, HTTP/2 and DoQ,
and native DoT and HTTP/2. Each observes one retained connection through three
queries and repeated resource reports. Shutdown either releases the managed
capacity or exposes retained QUIC draining ownership. Existing default signal
output and held-worker shutdown controls also pass.

The first capacity-wait test observed a cooperative scheduler yield before
its second capacity acquisition, so it had not reached the intended global
wait. Its corrected manual poll runs unconstrained until the actual capacity
wait; production scheduling and capacity code are unchanged. The excluded
first attempt and successful rerun are retained outside Git. The first workspace
run passed 1,104 tests with sixteen ignored before the
native sampler correction. The final locked Rust 1.99.1 workspace run passes
**1,105 tests, sixteen ignored**, across 95 result summaries. The full
DNSCrypt-enabled daemon package passes **171 tests, four ignored**. Strict
workspace Clippy with all targets and features (`-D warnings`), the locked
workspace build and formatting pass. The API-plan check covers 287 pairs;
optional client and upstream-source comparisons remain skipped. Twenty-eight
merged reference-integrity, freshness and deviation tests pass. The
[Q046 follow-up](q046-ownership-follow-up.md) records the paired telemetry
and ownership checks. Independent review, condition coverage and S01
acceptance remain open.

Dev advanced to `1f014ed2` during verification with a release-harness refresh
and historical S03 checker corrections. Those incoming changes alter no Rust
runtime inputs. Their immutable reports retain their recorded scope. The main
verifier explicitly requires current egress/TLS and UDP-receive harness
qualification before proceeding to historical S03 summaries. The release and receive
campaigns both required new captures after the resource reporting changes.

## UDP receive and truncation at `1e53ee8f`

The [receive harness](../s03/receive-harness-1e53ee8f/README.md) now compiles
the original Rust file unchanged. Both builds reproduced the wildcard,
concrete and oversized-packet cases twice. The raw audit reconstructed all
twelve profiles, and a separate checkout verified both reports. Each build
rejected all seven controls. Independent review remains open. The freshness
report at this revision flagged the other sixteen registered campaigns,
including the egress/TLS harness. The integrated verifier stopped at the
earlier forwarding runtime.

## ECS stale refresh at `79e55d3b`

For S05-STALE-002, four simultaneous single-CPU loopback runs on the
`909a835d` runtime returned the stale /16 A record while a new /24 resolver
loaded platform trust roots. Preparing the configuration once per plain
ECS route allowed all four corrected runs to return the zero-TTL CNAME and
target A, followed by the fresh recovery address. The stale wait remained
200 ms. The two new regressions in `backend.rs` and `native/ecs_tests.rs`
passed with the other eight S05-STALE-002 unit tests. These runs exercise
the Rust candidate only.

## Consolidated resource reporting at `909a835d`

The current S01 report uses schema version 2. Native snapshots now report
foreground queue waiters from an explicit task-owned counter rather than
inferring them from separately sampled flight and worker counts. They also
report prefetch and refresh permits, cache charge, failure entry and expiry
record counts, and failure TTL. The native failure map has no separate byte
charge, so its byte limit stays explicitly unconfigured. Explicit-forwarder
reports include charged failure-cache bytes and their expiry records.

The client admission collector uses a nonblocking snapshot and keeps the
established version 1 signal format; a busy lock produces an unavailable report
line. Managed encrypted-pool reports include aggregate and endpoint capacity,
reservations, claimed owners, waiters and retirement. They retain no socket
pools and make uninstrumented upstream owners unavailable. RSS budgets remain
unconfigured. Schema consumers now assert stable report fields instead of
debug-struct formatting.

The locked Rust 1.99.1 tests pass across `tdns-resolver`, `tdns-transport` and
`tdnsd`; all-target, all-feature workspace Clippy passes with `-D warnings`,
and formatting checks pass. An initial focused daemon run still expected the
old version 1/debug report; its parser now checks the version 2 fields and the
full package rerun passes. The first Clippy pass also identified a single-item
loop in the updated report test; it was simplified and strict Clippy rerun.
The Q046 comparison now covers both configured transports and the separate
deadline lifecycle. Independent review and S01 decision coverage remain open.
These candidate tests do not accept S01 or transfer structural coverage credit.

## Resource report follow-up at `b272ca4`

The `b272ca4` candidate reported daemon budgets at version 3, native resolver
budgets at version 4, explicit-forwarder budgets at version 3, unmeasured
resources at version 2 and client admission at version 1. Native cache expiry
reclamations are distinct from FIFO evictions. Explicit multi-target forwarding
counts omitted response diagnostics without retaining their payloads. A new
two-peer regression drives both peers to return oversized EDE diagnostics and
checks that the route report records both omissions exactly once.

The follow-up worktree is based on `b272ca4525d722282a9f52beb50600594db03e68`.
Rust 1.99.1 formatting, `git diff --check`, the focused `multi_target` case and
workspace all-target Clippy (`-D warnings`) pass. An earlier parallel package
rerun was interrupted while separate fixture builds were active and `df`
reported the host filesystem at 100% use; it supplies no test result. The
completed `cargo +1.99.1 test --locked -p tdns-wire -p tdns-resolver -p tdnsd
-- --test-threads=1` run passed with one Cargo build job. It used
`CARGO_TARGET_DIR=/var/tmp/tdns-material-target-repeat`, incremental compilation
off and debug info disabled. The new two-peer case also has its own focused
pass. At that revision, no pinned-original resource telemetry or independent Q046
review had been produced. The later paired captures are recorded in the
[Q046 original report](original-resource-reporting/README.md) and
[candidate comparison](candidate-resource-comparison.json); the current
schema-7 pair is at `1b5115e8`, and independent review remains pending. At
that revision, the resolver and wire changes reopened
18 registered S03–S06 campaigns. The integrated verifier stopped at the
earlier forwarding build.

## Route-sharing requalification before schema 6

<a name="current-requalification-after-q046"></a>

The [checkpoint](REQUALIFICATION-CHECKPOINT.md) distinguishes historical
qualification from the [schema-5 Q046 pair](q046-schema-5-0679be00/candidate-resource-comparison.json)
at `0679be00`. Two candidate captures retain all 13 configured
route mappings and add the iterative root-to-leaf schedule. The comparator
rejects 46 candidate and 14 original controls. The original observer revision
remains `68857437`, separately recorded from the Rust candidate. The iterative
candidate matched the original's 10,000 ms configured deadline.
Process FD/socket totals are best-effort candidate-only samples. The checkpoint
also records S05 follow-ups and shared-host diagnostics since
[`4633f709`](campaign-freshness-4633f709.json).
Q042 target-host qualification remains open. The offline
[Q046 verifier](../../tools/reference/verify_q046_current.py) replays the
committed reports and checks for source drift. The [snapshot replay](replay-ce940b93.json) passes 14 selected campaigns.
Strict replay stops at the older S05 retry-deadline capture after verifying
forwarding and S03. Independent review, unmeasured
owners, decision coverage and S01 acceptance remain open.
