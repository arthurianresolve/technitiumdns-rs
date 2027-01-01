# Requalification checkpoint

## Verifier audit at `04e57bd7`

The serial [S05 follow-up verifier](../../tools/reference/verify_s05_followups.py)
returned exit 3 with 14 current passes, 29 checks requiring requalification,
and no failures. Every stale check passed archive validation; those archived
results do not qualify the current candidate. The [integrated-forwarder
verifier](../../tools/reference/verify_integrated_forwarder.py) also returned
exit 3 after its historical and scoped checks passed. Its current-source
record explicitly leaves `full_process_matrix_replayed` false, so it correctly
withholds full-matrix qualification. The signed authority pair and the other
stale follow-ups need current-source observations; no verifier gate should be
relaxed to clear them.

The repository registry contains 37 campaigns. The older `5 of 35` replay
below is tied to `c0a58dcd`, and the earlier statement that all 43 follow-ups
passed is historical. S05 still has open current-source evidence,
independent-review and acceptance work.

## Signed ECS refresh at `d38f800a`

The [six-schedule current-source signed ECS replay](../s05/signed-ecs-current-d38f800a/README.md)
passed its standalone verifier: 64 distinct daemons produced 512 client
replies and 256 observer cache snapshots across DoT and DoH overlap, exact,
and zero-cap schedules. It verifies only this matrix. The authority pair and
other stale follow-ups remain separate, and the full integrated process matrix
is still unqualified.

## Signed integrated authority refresh at `e9f2c737`

The [current-source authority pair](../s05/integrated-current-e9f2c737/README.md)
passed independently: 94 local-authority controls across two distinct 47-case
process runs, with 109 ordered result lines in each. Its build and source
bindings are checked by a separate verifier. The integrated bundle remains
pinned to its original source. The current-source requalification binds the
resolver pool and shutdown changes to their source diffs and locked release
regressions. A fresh denial pair covers current wire and peer-work observations.
The 162-daemon process matrix remains unqualified; no current signed authority
or ECS matrix is inferred from this scoped evidence.

## Latest recorded 46-check follow-up replay

The [S05 follow-up report](../s05/followup-refresh-509ca8c7.json)
was run at `509ca8c7` and records 26 current passes, 20 checks requiring
requalification, and no hard failures. It includes a digest inventory of all
824 tracked Python verifier sources. The receipt predates the checkout
isolation fixes, so refresh the 46-check replay before relying on its verifier
inventory. The 20 stale checks passed archive validation only and remain open
for current-source evidence.

<!-- published replay: replay-c0a58dcd.json -->
<!-- replay status -->

[Replay at `c0a58dcd`](replay-c0a58dcd.json) recorded **5 of 35 campaigns passing**.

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

The 28 failed campaign checks all report `inputs=requalification_required`;
their earlier source-bound evidence cannot qualify the current candidate.
Requalify those inputs before treating a checker failure as a product result.
Five checks passed, the S05 follow-up check still requires requalification,
and the Q042 target-host result remains unqualified.

The [deployment plan](../performance/q042-qualification-plan.json) lists six
outstanding inputs. The shared-host replay remains diagnostic. No independent
review, MC/DC credit or slice acceptance follows from a campaign pass.

## S05 follow-up refresh at `dd38c730`

The serial [43-check follow-up run](../s05/followup-refresh-dd38c730.json)
recorded 14 current passes, 29 checks requiring requalification and no
failures. Its verifier source fingerprint covers all 813 Python files under
`tools/reference`. The current-source [default cache and UDP replay](../s05/cache-default-72b2ad10/README.md)
and [encrypted-padding regression](../s05/encrypted-padding/README.md#current-source-release-regression)
passed. The [plain-retry comparison](../s05/plain-retry-cache/README.md#current-source-replay-at-dd38c730)
also passed with eight isolated candidate processes and direct cache snapshots.
The archive checks retain content pins for the earlier c76eb208 cache, retry
and padding reports and the 4d5426ec and c76eb208 integrated-forwarder bundles.
The signed-authority integrated pair remains stale, along with the other 28
stale follow-ups; each requires its own current-source replay.

## S05 follow-up refresh at `72b2ad10`

The serial [43-check follow-up run](../s05/followup-refresh-72b2ad10.json)
recorded 13 current passes, 30 checks requiring requalification and no
failures. Every stale check passed its archive validation; those archived
results do not qualify the current candidate. The current [default cache and
UDP replay](../s05/cache-default-72b2ad10/README.md) passed 13 schedules and
four source-port reuse captures across 80 unique daemons. The current
[encrypted-padding regression](../s05/encrypted-padding/README.md#current-source-release-regression)
passed twice. The combined cache verifier still stops on the separate signed
authority pair, whose captured daemon and peer remain bound to an older runtime.
That pair and the other 29 stale follow-ups still need their own current-source
replays.

## Indexed cache requalification at `df06f986`

The two UDP checks and all 43 S05 follow-ups passed on a clean checkout.
The [previous replay](replay-47efc68f.json) had rejected the older UDP
inputs and identified 39 stale follow-ups. The new checks used the
[14 private UDP release artifacts](../README.md#offline-verification)
from `ee75756b`, [109 wire cases](../s03/udp-boundaries/requalification-ee75756b/comparison.json)
and [two fuzz runs](../s03/udp-boundaries/requalification-ee75756b/fuzz-runs.json)
with 10,000 MSRV and 100,000 AddressSanitizer iterations. All 109 TCP
responses matched. UDP matched in 80 cases and reproduced 27 extended
DNS error differences and two glue differences without an OPT record.

The separate aggregate comparison passed with the refreshed
[MTL fork observations](../s05/pq-dnssec-mtl-forks-ee75756.json).
The ECS replay audited 9,408 Rust trials across 15 schedules at `ee75756b`.
The first IPv6 encrypted denial audit could not find the executable.
Restoring the same binary at the expected path allowed all 192 trials
to be checked against their original captures.
The signed controls also used the [stock build](../s05/signed-original-bc39de29/report.json.gz)
from `bc39de29`. The [native HTTPS FIN comparison](../s05/native-doh-fin-71730e5f/comparison.json)
matched all 84 client replies and retained the upstream DNSSEC OK
difference. The [stale TTL replay](../s05/stale-ttl-c76eb208/report.json.gz)
recorded 36 differences in 108 comparisons.

The [VM108 cache replay](../s15/vm108-cache-c76eb208/README.md) matched
557,056 replies. Hot refetches fell from 512 to zero. Daemon CPU time
rose 8.8% and peak RSS rose 11.6%. The [paced pilot](../../tools/perf/VM108-PILOT.md)
derives proposed rates from paired Technitium and Rust observations.
Those rates remain unmeasured and the Q042 deployment baseline stays open.

## Indexed cache and forwarding at `47efc68f`

The [cache measurements](../s05/CACHE-LOOKUP-OPTIMIZATIONS.md) describe
the replacement and warm-read improvements, the slower cold admissions
and the increased per-entry charge. Both HTTPS FIN comparisons matched
their reviewed outcomes. The [explicit route](../s05/doh-fin-comparison-3972c64f/comparison.json)
covered 72 replies and the [native route](../s05/native-doh-fin-3972c64f/comparison.json)
covered 84. The upstream DNSSEC OK differences remain visible.

The clean replay used the 14 recorded private UDP artifacts. Both UDP
checks rejected older runtime inputs. Four S05 follow-ups passed and
39 require new captures. Their archive checks passed. The separate
aggregate DNSSEC check also rejected the earlier MTL fork capture.
This checkpoint leaves all input baselines unchanged.

## Baseline update at `d5534219`

The [clean run at `479c868a`](replay-479c868a.json) supported 31 baseline
updates in `3119cafe`. All 43 S05 follow-ups passed again on that revision.
Commit `d5534219` pinned their baseline to `3119cafe` and left the Q042
deployment baseline unchanged. The committed-input scan then found 32
unchanged sets and no missing registered paths.

The first isolated replay lacked the private S03 UDP build log. Restoring
the [14 recorded files](../README.md#offline-verification) allowed the
release check to pass separately. A full rerun with those artifacts produced
the published report. The separate Q045 check and configured-route Q046
comparison also passed. See the [selected reports](../README.md#selected-reports)
for producer identities.

## Historical checks

The entries below record earlier revisions, including superseded failures.
Start with [the persistence fixture repair](#recovery-on-b142287c) or
[the ECS and offline replay](#ecs-and-offline-replay-at-479c868a) for the
sequence leading to the baseline update.

## Recovery on `6dff0228`

[Verify 52657417669](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52657417669)
reported a stale waiter lifecycle matrix and an integrated forwarder source
mismatch. After the unsigned AAAA persistence merge, both lifecycle matrices
ran again with 26 observations each. The new [forwarder build](../s05/integrated-forwarder-6dff0228/build.json)
passed 134 release tests, 94 authority controls and six signed ECS schedules
with 512 replies and 256 snapshots. A [second denial pair](../s05/integrated-denial-090b952a/manifest.json)
used four more processes. The earlier failed release run had two interrupted
UDP reads. The fixture now retries those reads within its original deadline.

The [S03 inventory](../s03/current-refresh-6dff0228/summary.json) contains
3,685 compiled occurrences. Both quiescence copies remain visible. ECS
record 6006 was zero in the measured profiles only. A preliminary UDP build
reused an observer library from a shared target and was excluded. The new
ordinary build used freshly compiled workspace packages. The collector
rejects cached project artifacts and isolates its default target.

The new configured-route and DNSCrypt observations, all nine Q040 schedules,
32 deadline processes, both 96-trial handoffs, 13 cache-state suites, eight
admission runs and the explicit and native DoH FIN schedules passed their
individual checks. DNSCrypt still lacks an original counterpart. The broader
ECS matrices and VM108 measurements require their own completed runs.
Q042 still needs an approved deployment workload, a separate generator and
absolute service limits. No independent review, MC/DC credit or slice
acceptance follows from this checkpoint.

## Runtime check at `cc8d3421`

The [unsigned AAAA persistence change](../s05/MI-039-PERSISTENT-CACHE.md)
changed the resolver and added a separate daemon ownership report.
`verify_evidence.py` stopped at Q046 because
`crates/tdns-resolver/src/lib.rs` changed after capture. The
[configured-route comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/45233272/evidence/material-improvements/candidate-resource-comparison.json) and
[DNSCrypt lifecycle pair](dnscrypt-ownership-ea0c373b/manifest.json) published
in `45233272` used `ea0c373b`. Both require requalification on this runtime.
The DNSCrypt archive check passed for two daemons, 14 lifecycle samples and
24 listener observations. Original DNSCrypt counterparts remain unmeasured.

At `cc8d3421`, the committed-input scan found all registered paths and
flagged all 33 campaigns for requalification. The independent replay
rejected 30 source, lockfile or input bindings. The Q042 shared-host history
passed. Target qualification remains open pending an approved host,
independent traffic generator and absolute throughput, loss, p99 latency,
CPU, memory and recovery limits. The first S05 follow-up attempt was interrupted
while waiting for a live ECS capture. A separate serial retry with
`verify_s05_followups.py --jobs 1` completed all 43 checks. The original
waiter lifecycle passed. The other 42 passed archive verification and
require fresh runtime evidence (exit 3). No behavioral regression follows
from a source mismatch alone.

See the [selected reports](../README.md#selected-reports) for the replay
inputs. The separate Q045 check passed for its pinned reports. No baseline,
independent review, MC/DC credit or slice acceptance advanced.

## Earlier multi-peer persistence checks

The [configured-route pair](q046-configured-d032896c/README.md) and
[DNSCrypt pair](dnscrypt-ownership-v2/README.md) passed for `d032896c` after
the ordered multi-peer change in `04141201`.

## CI and resolver verification after the HTTPS changes

[Verify 52612613481](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52612613481)
caught a missing Q040 archive in the freshness registry. Adding the DS-cut
report restored all 29 freshness tests. In
[Verify 52612915360](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52612915360)
the runtime, package, DNSCrypt and reference jobs passed, including 1,811
offline reference tests. The evidence job rejected the old S03 inventory.

The [replacement inventory](../s03/current-refresh-7664bbfc/summary.json)
at `7664bbfc` matched the executable, compiler exports and raw profiles.
The quiescence counter moved to record 18808 in both copies. There are
still 137 counterless functions. No MC/DC credit was assigned. The
[detached replay at 53fb2b64](replay-53fb2b64.json) passed 24 of 32
campaigns, including transport, feed and integrated forwarding.
Native audits covered 26 waiter trials, 32 caller-deadline trials, 56 retry
trials, eight DoQ processes, eight maintenance processes, 38 routing
processes and ten forwarding-index trials.

### HTTP/2 body handling and renewed evidence

The subsequent Hickory changes altered daemon inputs. A detached replay
at `4b559b6c` passed two campaigns and rejected 28. S05 followups required
fresh observations and Q042 remained unqualified. The older evidence
retains its own producer revisions, including the VM108 measurements below.

- The first merged Q046 check identified the changed resolver manifest.
  [Two new trials](candidate-resource-comparison.json) at `bb7b3d53`
  reproduced 13 shared and 25 candidate-only field mappings and rejected
  all 63 Rust and 14 original controls. The distinct EDNS option sharing
  regression and [15 adaptive forwarding and health tests](../s05/adaptive-health-regressions-c21f28de.json)
  passed. The two focused test groups passed 169 and 183 tests respectively.
- The [route](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52614735563),
  [cache](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52614735285)
  and [DNSCrypt](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52614735215)
  artifacts from `5957fe79` matched their archive digests and source.
  Local checks verified three route pairs, eight admission processes,
  13 cache schedules and the DNSCrypt decision identities.
- Changing a shared feed input required a [fresh native FIN comparison](../s05/native-doh-fin-8bc1440b/README.md).
  Four original processes completed before eight Rust processes ran. All 84
  replies matched. The upstream DNSSEC OK difference remains open.
  A new registry test caught three missing cohort paths before registration.
  The merged freshness, FIN, feed, Q046 and aggregate checks passed 115 tests.

### Merged replay at `4dd03f7d`

The [clean snapshot](replay-4dd03f7d.json) passed six campaigns. These
covered native admission, cache state, native routes, adaptive health,
native HTTPS FIN and the shared-host Q042 history. The 24 failed campaigns
rejected stale runtime bindings. The separate S05 audit passed the original
waiter lifecycle and rejected 42 stale captures. All 42 archive checks
passed. [Q042 target qualification](../performance/q042-qualification-plan.json)
still lacks six deployment input groups.

The aggregate comparison accepted the new Q046 pair, then rejected the
integrated forwarder built before the HTTP/2 change. No baseline is
advanced here. Current-source replay, independent review and deployment
qualification remain open.

## HTTPS origin and hybrid cache replay

[Verify 52608295209](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52608295209)
rejected the pre-HTTPS release. The [replacement build](../s05/integrated-forwarder-2f95645a/build.json)
records the ordinary release at `2f95645a`, the forwarding test target,
authority peer and signed ECS captures at `82db38de`, and the separately
repeated denial and observer pair at `7664bbfc`. These commits have identical
daemon inputs. Each capture must match the release runtime manifest and
its own committed observation sources. A change to the standalone Q040
denial tests reopened that pair. The earlier capture rejected the source
difference. Replaying both stock and observer daemons on the merged test
tree restored all 16 cache publications. [Verify 52608712533](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52608712533)
then passed forwarding and rejected the previous transport inventory. The same
run flagged two Rust formatting differences in the Q040 residency test.
Rust 1.99.1 formatting now passes. After formatting, both denial pairs were
captured again. The forwarding, VM108 and denial-handoff group passed 69
tests. The performance tooling passed 104 tests. A missing capture revision,
a different runtime and a substituted pair are rejection controls.

- Low disk space interrupted the first builds. After reclaiming private
  build caches the locked offline Rust 1.99.1 release passed all 134
  forwarding tests. Two authority runs verified 47 controls each.
  Six signed ECS profiles verified 512 replies and 256 cache selections.
- The [route](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52605478741)
  and [cache](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52605478621)
  artifacts passed archive SHA-256, producer and local replay checks for
  three route pairs, eight admission processes and 13 cache schedules.
  All 25 cache, route and origin tests passed. A separate 49-test run
  covered Q046 source scope, automatic feed changes and feed decisions.
- The [DNSCrypt capture and independent replay](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52605478692)
  preserved 57 protocol and 18 admin sites and their event identities.
  The source preflight and freshness checks passed with the replacement.

### VM108 at `2f95645a`

The [frozen plan](../s15/vm108-cache-2f95645a/REPLAY-PLAN.md) ran on
the user-confirmed VM108. Both binaries passed two DNS ID-wrap checks
each. The [four serial runs](../s15/vm108-cache-2f95645a/report.json)
matched all 557,056 replies on CPU 7. Other builds and tests for this task
were paused. The shared VM had unrelated activity.

| Run | Seconds | CPU ticks | Peak KiB | Hot refetches |
| --- | ---: | ---: | ---: | ---: |
| Baseline A | 298.053 | 1,295 | 12,156 | 256 |
| Candidate A | 300.021 | 1,426 | 13,436 | 0 |
| Candidate B | 297.929 | 1,325 | 13,260 | 0 |
| Baseline B | 296.907 | 1,231 | 11,968 | 256 |

Both builds answered 544 requests per cycle. The candidate avoided the
baseline's hot refetch in all 512 candidate cycles. It used more CPU
ticks and peak memory in both comparisons. The workload includes a fixed
expiry wait. These observations establish no throughput or latency
improvement. There is no agreed performance margin or service limit.

### Earlier verification at `2d48973c`

The pre-HTTPS comparison passed the transport inventory, integrated
forwarding, 26 native waiter processes, 32 caller-deadline processes,
56 retry processes, eight DoQ daemons, eight cache maintenance processes,
38 native routing and referral daemons, ten forwarding-index trials,
eight admission processes and 13 cache-state schedules. It then rejected
the earlier stale-referral daemon binding for `crates/tdnsd/src/dns.rs`.
That run cannot qualify the subsequent HTTPS implementation.

The first forwarding-index candidate run lacked the original-first
manifest. It was kept separate. The [collection driver](../../tools/reference/collect_forwarding_candidates.py)
checked the 14 original processes, 769 physical rows and 480 selector rows
before recording and running the ten new candidate profiles. A first
offline test attempt mixed two denial fixture revisions while a capture
was changing. The consistent checkout passed all 183 focused tests.

## Hybrid cache replay at `a7fefa64`

The [clean snapshot](replay-a7fefa64.json) passed all 12 selected campaigns.
Reproduce at that revision with
`python3 -Bu tools/reference/replay_campaigns.py --jobs 3 --snapshot`
and an `--only` argument for each listed ID. These results cover the
hybrid cache before the later vendored NSEC3 documentation update.
The newer vendor tree changes the source identity.

- [Verify 52590436903](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52590436903)
  exposed an offline FIN test dependency on a live HTTP/2 peer. The expected
  modes now belong to the verifier. A clean environment with only the locked
  verification packages passed all 30 FIN and aggregate-binding tests.
- [Verify 52594491929](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52594491929)
  rejected the earlier Q046 capture and the linear ECS profile tests.
  Two isolated runs at `dab34453` matched 13 original fields and retained 25
  candidate-only fields. All 63 candidate and 14 original controls were rejected.
  The historical benchmark tests now use the source tree that published the
  dual-stack profile. A modified cache source fails the same validator.
  The [performance workflow](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52597589841)
  passed with Git history available.
- [DNSCrypt capture 52590436884](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52590436884)
  failed to compile after resource accounting changed. The collector uses the
  current constructor and capacity guards. An offline preflight checks both
  sets of source expressions. Independent local and
  [hosted release builds](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52597589964)
  reproduced 57 protocol and 18 admin sites.
- [Verify 52597589830](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52597589830)
  advanced past Q046 and stopped at the integrated forwarder.
  The first forwarding test run at `dab34453` passed 133 of 134 tests.
  S03-EDE-OPTIONS-COMPACT-VALID failed the upstream silence assertion.
  It passed three isolated retries. The original assertion omitted the
  error kind, so the precise cause remains unknown. The fixture now
  retries interrupted reads against the original deadline and reports
  unexpected socket results. All 134 release tests passed at `2934e840`.
  Five missing compile-time fixtures in the sparse peer checkout were
  restored before the successful build. The
  [integrated replay](../s05/integrated-forwarder-dab34453/build.json)
  verified 94 authority controls, 512 signed ECS replies, 256 snapshots and 16 denial publications.
- The [transport inventory](../s03/current-refresh-dab34453/summary.json)
  reproduced the ELF, source parser and LLVM maps. Two early observer
  captures rejected uncommitted layout changes. The reruns used the
  committed tables. Ten CLI, 12 listener and 36 HTTP profiles were
  reconstructed, with four ECS audits and 48 quiescence processes.
  The inventory retains 137 counterless functions. The feed check reran
  nine schedules twice. The original feed observations remain separate.

### VM108 at `10f2e50c`

The [frozen replay](../s15/vm108-cache-10f2e50c/REPLAY-PLAN.md) used the
confirmed VM108 host, a byte-identical rebuild of the original baseline
and the ordinary release daemon before the hybrid index. All four ID-wrap
checks and [557,056 replies](../s15/vm108-cache-10f2e50c/report.json)
passed. The baseline refetched the hot entry once in each of 512 cycles.
The candidate made zero hot refetches in 512 cycles.

| Run | Seconds | CPU ticks | Peak KiB |
| --- | ---: | ---: | ---: |
| Baseline A | 294.812 | 1,159 | 11,968 |
| Candidate A | 295.585 | 1,235 | 13,136 |
| Candidate B | 295.335 | 1,232 | 12,988 |
| Baseline B | 294.796 | 1,155 | 12,004 |

The candidate used more CPU and memory and took slightly longer in both
runs. These descriptive observations establish no speedup or service
limit. Independent review, deployment, load, MC/DC and slice acceptance
remain open. Q042 still lacks six deployment inputs.

## Native FIN integration at `ece6d6f5`

The [verification record](verification-ece6d6f5-native-fin.json) records
**1,300 passing Rust workspace tests**, zero failures and 16 ignores across
100 result groups. Rust 1.99.1 formatting, locked offline build and all-target
Clippy pass. DNSCrypt feature checks pass eight filtered and 14 package tests.
The publication and post-merge Python batches pass 75 and 88 tests respectively.

This merge includes remote `10f2e50c`, including DNSCrypt ownership reporting
and the separate MI-028 daemon profile. Q046/Q045 pass; aggregate replay next
rejects the integrated-forwarder runtime binding. All **32 campaigns require
requalification**, with no missing inputs. No baseline advances here. The
native and explicit FIN captures below retain their actual `ca372bd6` producer.
The native DO, replay and HTTP authority findings remain open.

The next priority is **S04 closure**, as requested: complete the held-response
parser and enable-state cases under Q047, qualify the affected comparisons and
assemble the independent review and acceptance evidence. The full remaining
material-improvement and owning-case goal remains active; no slice is accepted
by this publication.

## Native default FIN capture at `ca372bd6`

The [new comparison](../s05/native-doh-fin-ca372bd6/README.md) freezes four
fresh native Technitium processes before eight Rust native captures. Across TLS
1.2 and TLS 1.3, all 84 client replies and EDE diagnostics match. Eight further
Rust processes [requalify the explicit route](../s05/doh-fin-comparison-ca372bd6/README.md)
against its unchanged frozen originals. Total new daemon processes: **20**.
The ordinary default-feature daemon was built at runtime-equivalent `7d697b16`.
Raw profiles, binaries, logs, keys and certificates remain private.

The native unpooled path makes one extra replay and omits the non-default port
from HTTP authority. Both native Rust modes set DO where the original clears
it. These findings remain open under Q033 revision 34; no exception is approved.
A new source-bound registry entry brings the campaign inventory to **32**.
No baseline advances on the strength of the captures alone.

The aggregate replay at `7d697b16` passed the restored negative-admission
archive, then found an undefined `previous_pq_mtl_latest` binding. The first
corrected run reached a second undefined `previous_latest_policy` binding.
Both historical bindings are restored, duplicate reads are removed, and the
new static aggregate-binding regression rejects this class of missing name
before the expensive archive replay. Both failed logs remain retained.
The 22 focused comparator and binding tests pass. A complete current-source
aggregate replay, further findings, MC/DC and independent review remain open.

## Schema-seven replay at `7abb039c`

The [clean snapshot](replay-7abb039c.json) passed 29 of 31 campaigns with
`python3 -B tools/reference/replay_campaigns.py --jobs 3 --snapshot`.
Only those 29 baselines advance. The S05 group passed 27 checks. Its 15
ECS route and view checks and VM108 still required new observations.
All 16 corresponding archive checks passed. Q042 still lacks six target
inputs. The later DNSCrypt resource-reporting change in `f65296ac` reopens
the affected runtime checks.

- [Verify 52580409267](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52580409267)
  rejected the overwritten admission history. Commit `970b421f` restores the
  46 pinned reports and preserves the other observations in
  [their own archive](../s05/native-source-13737268/README.md).
  [Verify 52582577616](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52582577616)
  then stopped at an undefined historical DNSSEC record. Commit `7ba9877a`
  restores both bindings. Local comparisons reached the original 42
  algorithm and 55 policy checks. A BIND build without DoH failed readiness
  and supplied no observations. The repeated trials used the pinned DoH build.
- The [UDP destination replay](../s03/udp-destination-daemon-current.json)
  passed from a detached checkout. Its LLVM export now requires exactly one
  compiled source path. The earlier checkout path had selected the entire
  export. The wire checks cover 109 UDP budgets, 18 TXT, eight service and
  three SOA cases. The 27 EDE and two glue differences remain visible.
- The [Q040 denial run](../s05/denial-corpus-bc8be5d9/report.json.gz)
  covered 154 processes and 322 replies. Two initial attempts stopped at
  the six-second harness deadline. The four unsupported-algorithm and flag
  cold calls took 10.002 to 10.015 seconds with a 12-second harness timeout.
  Earlier signed-original attempts missed their UTC window. The completed
  [signed run](../s05/signed-original-ff1933d3/report.json.gz) and eight other
  signed checks passed. The paired zero-cap and signed-denial schedules
  each passed twice. Frozen original observations remain separate.
- A preliminary DO/signature trial used a different binary and was excluded.
  The selected run binds the same stock binary as the DNSSEC replay. The
  background driver rebuilt outside Git matches its original digest.
  The stale-TTL comparison retains 36 differences in 108 comparisons.

These observations grant no deployment, load, MC/DC or slice acceptance
credit. Independent review remains open.

## HTTP retry publication at `e15ff9d9`

The [verification record](verification-e15ff9d9-http-reconciliation.json) records
1,296 passing Rust workspace tests, zero failures and 16 ignores across 100
result groups. Rust 1.99.1 formatting, locked offline build, all-target Clippy
and DNSCrypt checks pass; the feature-filtered and package tests pass seven
and eleven tests respectively. The Rust inputs match the final merged runtime.
The corrected 181-test Python batch and 63 final merge tests pass.

The [clean 27-campaign replay](replay-025a9594-http-reconciliation.json) passes
at `025a9594`. The subsequent merge includes remote `dfda40dd` and changes
no Rust runtime inputs. That remote also restores the historical negative
admission files which stopped the aggregate check. Their pinned digest and
independent comparison now pass. The full aggregate was not rerun after the
restoration. Q046 still matches 13 original fields and records 25 candidate-only
fields, with 63 candidate and 14 original controls rejected.

At the final merge, **two campaign input sets are unchanged and 29 require
requalification**, with no missing inputs. No baselines advance in this
publication. The successful user-requested HTTP retry below remains evidence
for its schema-six producer; newer schema-seven captures retain their selectors.
Independent review, remaining owning cases, MC/DC and slice acceptance stay open.

## Q046 schema seven at `66f007e0`

The [clean replay](replay-66f007e0.json) passed all 27 selected campaigns
with three workers. Reproduce at that commit with
`python3 -B tools/reference/replay_campaigns.py --snapshot --jobs 3`
and one `--only` argument per recorded ID. Only those baselines advance.
The shared-host performance check verifies historical results. Deployment
qualification, both UDP campaigns and the S05 follow-up group remain open.

- [Integrated forwarding](../s05/integrated-forwarder-bc8be5d9/README.md)
  passed after [Verify 52577088030](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52577088030)
  rejected the earlier runtime. Captures used `bc8be5d9` and its
  runtime-equivalent descendant `eae66e9d` for dependent comparisons.
  Early deadline and authority preparations lacked frozen files in sparse
  checkouts. Restoring those files allowed the original-first trials to run.
  A route comparison rejected paths outside its checkout and then passed
  from the published paths.
- The [caller](../s05/waiter-deadlines-bc8be5d9/report.json) and
  [retry](../s05/waiter-retry-deadlines-eae66e9d/report.json) runs matched
  32 and 56 client reply hashes. Ten and 18 upstream DO-bit differences
  still need review. The [FIN comparison](../s05/doh-fin-comparison-bc8be5d9/README.md)
  matched all 72 replies and the recorded shutdown diagnostics.
- The [inventory](../s03/current-refresh-bc8be5d9/summary.json) records
  3,450 compiled occurrences and 128 counterless functions. Raw audits
  reconstructed ten CLI, 12 listener, 36 HTTP and four ECS profiles.
  The [feed observations](../s04/feed-status/decisions-bc8be5d9.json)
  cover two nine-case runs. Independent review remains open. These runs
  grant no MC/DC, deployment or slice acceptance credit.

## Schema-seven reconciliation and schema-six HTTP retry

The current Q046 runtime uses schema seven. The complete [S03 cohort](../s03/current-refresh-4d5426ec/README.md),
[fresh forwarding cohort](../s05/integrated-forwarder-4d5426ec/README.md) and
[independent FIN repetition](../s05/doh-fin-comparison-2da0701a/README.md)
were produced by the schema-six runtime at `4d5426ec`. The HTTP retry passed
72 new daemon processes and 36 raw reconstructions, using task-local aioquic
1.3.0. Its selected complete S03 denominator is 176 distinct processes.
The earlier successful HTTP run remains separate and is not counted twice.
See the [S03 execution record](s03-4d5426ec-execution.json).

These retained observations do not requalify schema seven. The canonical FIN
checker retains the incoming independent cohort; both independent Rust cohorts,
their frozen original inputs and all producer identities remain unchanged. No campaign baseline advances from
this reconciliation. The newer incoming `bc8be5d9` cohorts supply schema-seven
observations and retain the current selectors. Their 27-campaign replay is
recorded above; publication checks must recheck the combined inputs. Current
capture producers retain their incoming bytes: merging the schema-six layout
entries into those files made their source digests stale. The original readers
remain pinned at `63fa3e85`; they are not substituted into current captures.

The first reconciled Python batch passed 170 of 171 tests. The remaining
mapping assertion still expected seven duplicate LLVM names from schema six.
The schema-seven inventory has six: `NativeSocketSnapshot::quiescent` now has
one mapping with five physical records instead of two mappings with four
records. The fixed regression expects six names, six placeholders, 15 branches
and three duplicate physical symbols, with all 128 counterless functions still
visible. Neither observation grants coverage credit. Independent review,
remaining owning cases, MC/DC and slice acceptance remain open. Older
checkpoints describe their named revisions.

## Schema-six replay at `1a0084a3`

The [clean snapshot replay](replay-1a0084a3.json) passed all 15 selected
campaigns using three workers. Only those baselines advance to this revision.
The later Q046 schema-seven change to resolver socket accounting reopens them.
Reproduce on the named commit with `tools/reference/replay_campaigns.py
--snapshot --jobs 3` and one `--only` argument per listed campaign.

- The [lifecycle controls](../s05/native-waiter-lifecycle-4d5426ec/report.json)
  cover 26 executions. The [caller](../s05/waiter-deadlines-4d5426ec/report.json)
  and [retry](../s05/waiter-retry-deadlines-732b59a2/report.json) comparisons
  matched 32 and 56 reply hashes with no TTL delta. Original processes ran
  first. Ten and 18 upstream DO-bit differences still require review.
- The [cache admission](../s05/admission-cache-4d5426ec/report.json) and
  [state](../s05/cache-state-4d5426ec/report.json) raw audits passed eight
  daemon runs and 13 suites with 108 snapshots. Further audits covered
  eight maintenance processes, eight DoQ processes, 38 routing and referral
  daemons and ten forwarding-index runs after 14 original controls.
- Six route observations, 15 adaptive-health regressions and the
  [FIN comparison](../s05/doh-fin-comparison-4d5426ec/README.md) passed.
  The latter matched 72 replies and all diagnostics against the four frozen
  original runs. The S03 release, receive and TLS harnesses recorded eight,
  12 and 20 executions respectively. No MC/DC credit is claimed.
- Initial deadline setup lacked the reference runtime path. An admission
  attempt lacked the scratch directory and stopped before the trial. A
  duplicate cache preparation refused to overwrite the active collection.
  Both completed cache reports passed fresh raw audits. A cross-checkout TLS
  export failed because LLVM filters by source path. Replaying all ten raw
  profiles in each producing checkout passed, as did the paired build check.
- [Verify run 52571103010](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52571103010)
  rejected the cohort selector as a transport report. The regression now
  checks missing and malformed selectors separately from unexpected transport
  files and modified supplements. The selector still requires a complete
  cohort. Review, Q042 target-host qualification and slice acceptance remain open.

## Fresh forwarding at `4d5426ec`

The [new cohort](../s05/integrated-forwarder-4d5426ec/README.md) passes
134 release tests and 162 distinct daemon processes: 94 authority controls,
512 signed ECS replies, 256 snapshots and 16 denial publications. Five roles
each rebuilt 12 repository artifacts. The [execution record](integrated-forwarder-4d5426ec-execution.json)
retains source, executable and private log identities. No workload attempt
failed. The frozen original expectations are unchanged.

The subsequently completed S03 cohort is linked above; its selector now points
to `current-refresh-bc8be5d9` after the next remote merge. Remaining owning cases, independent review, MC/DC
and slice acceptance remain open. No campaign baseline advances in this publication.

## S03 tooling and ownership merge at `873a8b3a`

The [verification record](verification-873a8b3a-s03-merge.json)
records **1,296 passing workspace tests**, zero failures and 16 ignores in
100 groups, Rust 1.99.1 formatting/build/Clippy, 113 focused Python tests and
all DNSCrypt feature checks. The then-current schema-six Q046 pair passed 13
original fields, 24 candidate-only gauges, 59 candidate controls and 14
original controls.

The S03 selector now reads a separate registered input and rejects incomplete
cohorts. It selects the incoming complete `0679be00` cohort. Source and report
verifiers still enforce freshness. Exact listener source mappings support both
retained revisions; archive tests use matching source and evidence roots.
The [partial `d063d3e0` cohort](../s03/source-inventory-d063d3e0/README.md) preserves
its real build and capture identities after remote `f7de9d3d` changed runtime
code. Its listener setup failed before any daemon trial; no incomplete cohort
was promoted.

All **31 campaign input sets require requalification**. The aggregate gate
passes Q046/Q045, then rejects integrated-forwarder runtime source. No baseline
advances with this merge. The earlier 14 passing campaign replays retain their
recorded scope. Missing lifecycle/original counterparts, load, MC/DC, independent
review and slice acceptance remain open.

## Q046 schema-7 capture at `4bd0c3b0`

Two isolated Rust 1.99.1 captures at
`4bd0c3b0b761bc063408ec019f453b22763b8fe6` checked 42 lifecycle checkpoints
each. The verifier matched 13 original fields, recorded 25 candidate-only
owner fields and rejected 63 candidate plus 14 original controls. The
explicit-peer UDP route measured one owner while held and zero after release
and shutdown; the direct TCP fallback is covered by a separate regression.
The original exposes no equivalent socket-owner gauge, so these counts do
not establish socket parity. This pair requalifies Q046 only. Signed-cache
residency under load, DNSCrypt, QUIC, raw LLVM profile replay, measured
decision coverage, independent review and S01 acceptance remain open.
The campaign-input assessment reports all 31 registered campaigns as needing
requalification and no missing inputs. The parent at `f7de9d3d` reports the
same set, so this Q046 pair adds no new stale-campaign status beyond that
already recorded baseline.


## Q046 schema-6 capture at `6b5c4855`

The [historical pair](q046-schema-6-6b5c4855/candidate-resource-comparison.json) covers the merged
shared-flight and scoped-cache changes. Both isolated trials matched 13
original fields. The 24 additional Hickory gauges have no original
counterpart. The [capture record](Q046-NATIVE-SOCKETS.md) documents the
3,200 ms release target and checks for early and late release. This
requalification applies to Q046 alone. At `46c4f250` the separate registry
flagged all 31 campaigns for requalification and reported no missing inputs.
The following campaign counts describe their recorded revisions.

## Clean checkout and runner measurements

The first hosted replay at `6ce8ff63` could not resolve the historical TLS
producer `22a45fd9`. Its two patches were already present at `0dc9aa56`
and `f7f8bb18`. After comparing the changed files and runtime inputs,
`230d760e` restored the original ancestry with an unchanged tree. A fresh
single-branch clone without local object sharing verified the 20 TLS
executions and six harness tests. The full comparison then stopped at the
stale S05 retry-deadline report described below.

The two Rust runners were timed on the same shared Linux host after a locked
offline workspace test build on 1.99.1. The workspace sources and runner
scripts matched `50a1ce37` throughout. The runs used one Cargo target
directory, four build jobs, no incremental compilation and debug information
disabled for the dev and test profiles. Each process was timed from launch
to exit with a monotonic clock. No timed run recompiled a crate.

| Run order | Runner | Elapsed seconds | Passed | Failed | Ignored |
|---|---|---:|---:|---:|---:|
| 1 | Serial | 165.806 | 1,294 | 0 | 16 |
| 2 | Parallel | 88.245 | 1,294 | 0 | 16 |
| 3 | Parallel | 83.566 | 1,294 | 0 | 16 |
| 4 | Serial | 160.151 | 1,294 | 0 | 16 |

All four runs covered 100 targets. These timings precede separation of
the parallel groups' logs. Other verification work ran concurrently. Two
observations per runner describe this warm local workload only. Hosted CI
duration, resolver throughput and Q042 qualification require separate measurements.

## Route sharing and CI checks at `ce940b93`

The [clean snapshot replay](replay-ce940b93.json) passed all 14 selected
campaigns. The [FIN replay](replay-564ddc3a-fin.json) also passed after its
README was added. Only these passing campaigns advance. Of 31 registered
input sets, **14 are unchanged and 17 still need requalification**. Full
comparison replay now reaches the S05 retry-deadline report at `228c44ed`
and rejects its stale runtime. That campaign requires fresh original-first
runs and an audited caller-deadline parent. Its baseline stays in place.

### What changed and what was checked

- For Q026 / S05-SHARING-001, joined callers share the completed reply and
  multi-peer route key. Each caller still gets its own transaction ID. For
  Q043 / S05-ECS-001, expiry and overlap removal compact each scoped vector
  once and retain FIFO order. Regression tests exercise distinct IDs and
  64 scopes. No cache policy, stale deadline or transport default changed.
- Both serial and parallel Rust 1.99.1 locked offline workspace tests passed
  1,294 tests with 16 ignored across 88 executables and 12 documentation
  targets. Formatting, workspace build, all-target Clippy and the isolated
  route and DoT checks passed. CI requires both current-source replay and
  checker tests even when one fails.
- On the same [52-run cache report](../s05/cache-state-6f9bd889/report.json),
  counting Git launches with Python's subprocess audit event during group
  verification and archive validation gave 2,380 before batching and 916
  after, including 2,228 and 692 `git show` calls respectively. Both
  validations returned 13 suites. This measures process launches only.
- Fresh stock and observer [admission](../s05/admission-cache-f153c4c8/report.json)
  and [cache-state](../s05/cache-state-f153c4c8/report.json) records passed
  raw audits. Admission used eight daemons. Cache state used 72 processes
  and 108 snapshots. The [forwarding comparison](../s05/integrated-forwarder-0679be00/README.md)
  covers 134 release tests and 162 processes. The [explicit FIN pair](../s05/doh-fin-comparison-444859f0/README.md)
  retained all four independently frozen originals and matched their
  diagnostics in eight new Rust processes.
- The [S03 inventory](../s03/current-refresh-0679be00/summary.json) retains
  seven ambiguous mappings and 128 counterless functions. The ordinary UDP
  replay, instrumented controls, three harness pairs and 18 S04 feed
  observations were rerun. Excluded attempts included a missing parser,
  stale source coordinates and profile layouts, an incomplete observer
  checkout and a reused TLS harness. The parser was built, source positions
  and profile identities were checked, and the affected captures were
  repeated with complete inputs and separate TLS builds.
- Q045 checks the pinned two-interface reports and committed source tree.
  Two [schema-5 Q046 captures](q046-schema-5-0679be00/candidate-resource-comparison.json) match 13
  mappings and reject 46 candidate and 14 original controls. Both DNSCrypt
  release decision reports reproduced. Q042 target-host measurements,
  independent review, MC/DC credit and slice acceptance remain open.

## Forwarding and FIN snapshot replay at `30757360`

[Both selected campaign checks pass](replay-30757360-forwarder-fin.json)
on a clean snapshot. Only their baselines advance: **two unchanged input sets
and 29 requiring requalification out of 31**. The [execution record](replay-30757360-forwarder-fin-execution.json)
records 33 forwarding/parser/source tests, 58 FIN/campaign tests and current
Q046 verification. The aggregate stop remains stale S03 refresh-inventory
source. A matching S03 build and ordinary baseline are in progress separately;
its current pointer and baseline remain unchanged.

The [new FIN cohort](../s05/doh-fin-comparison-d063d3e0/README.md)
verifies eight new Rust processes against four retained original processes,
72 replies and zero diagnostic differences. Its qualification record preserves
the final controller commit-identity assertion and successful independent
post-run audit. Native/H1/reset/trust original counterparts, other lifecycle
cases, load, MC/DC, independent review and slice acceptance remain open.

## Fresh forwarding cohort at `d063d3e0`

The [new cohort](../s05/integrated-forwarder-d063d3e0/README.md)
passes 134 release forwarding tests and 162 distinct daemon processes:
94 authority controls, 512 signed ECS replies, 256 snapshots and 16 denial
publications. Five executable roles each rebuilt 12 repository artifacts.
The [execution record](integrated-forwarder-d063d3e0-execution.json)
records all 118 source inputs and private log digests. No workload attempts
failed. Frozen originals and archived producer identities are unchanged.

Aggregate verification passes Q046/Q045 and forwarding, then rejects stale
S03 refresh-inventory source. The snapshot replay above subsequently advances
only forwarding and FIN. S03 still needs a complete matching cohort. Independent review, MC/DC, broader lifecycle
counterparts and slice acceptance remain open.

## Ownership merge and provenance corrections at `61ac5547`

At `61ac5547`, the merged ownership-reporting runtime passes all **1,292
workspace tests**, with zero failures and 16 ignores, plus formatting, locked
offline Rust 1.99.1 build and all-target Clippy with warnings denied. The
[verification record](verification-61ac5547-ownership-merge.json)
records the 210 provenance/archive regressions, eight ECS controls, 57 current
Q046 scope tests and repaired historical adapters. The current Q046 pair
passes 13 mappings, 46 candidate controls and 14 original controls.

All **31 campaign input sets require requalification** after the production
ownership and source changes. The aggregate gate passes Q046/Q045 and next
rejects stale integrated-forwarder runtime source. The earlier forwarding and
FIN qualifications retain their tested-source scope. The
[S03 primitives at `9a409df0`](../s03/source-inventory-9a409df0/README.md) remain historical; its current pointer
and campaign baselines have not advanced. Independent review, MC/DC, broader
lifecycle counterparts and slice acceptance remain open.

The [new S03 source inventory](../s03/source-inventory-e3355cf2/README.md) at
`e3355cf2` passes 15 rejection controls and full raw reconstruction. Its seven
ambiguous mapping functions and 128 counterless functions remain explicit.
The rest of the S03 cohort must be captured before the current pointer or
campaign baseline advances; the aggregate gate still rejects the prior cohort.

## MI-003 body diagnostic correction at `d6285f09`
The [DoH body-read diagnostic correction](../s05/doh-fin-comparison-d6285f09/README.md)
at `d6285f09` matches the frozen original EDE 0/13 pair in eight new Rust
processes, with zero diagnostic differences. The earlier missing-EDE findings
remain archived. All 75 DoH schedules and 1,292 workspace tests pass, with
16 ignores; Rust 1.99.1 locked offline build, formatting and Clippy pass.
Two fresh Q046 captures requalify 13 mapped fields and reject 43 controls.
Q033/Q046, original native/H1/reset/trust counterparts, remaining lifecycle
work, load, MC/DC, independent review and slice acceptance remain open.

[Snapshot replay at `2d2d10a7`](replay-2d2d10a7-fin.json)
passes the corrected FIN comparison after merging remote `db51cdda`.
The [integration record](replay-2d2d10a7-fin-execution.json) records
38 rerun Python tests and complete runtime-object equivalence with the
qualified `d6285f09` source. The registry has one unchanged input set and 30
requiring requalification out of 31; only the FIN baseline advances.
The incoming UDP artifact/root/provenance replay fixes are retained, but its
current-runtime release capture still requires requalification.

The [integrated forwarding cohort at `e3355cf2`](../s05/integrated-forwarder-e3355cf2/README.md)
passes five separately built executable roles, 134 release tests, 94 authority
controls, 512 signed ECS replies, 256 snapshots and 16 denial publications in
162 distinct daemon processes. The [execution record](integrated-forwarder-e3355cf2-execution.json)
retains excluded attempts and private log digests. Source binding now covers
82 forwarding test and fixture inputs independently read from Git.

[Clean-snapshot replay at `7f301dd3`](replay-7f301dd3-forwarder-fin.json)
passes integrated forwarding and the corrected FIN comparison. The
[execution record](replay-7f301dd3-forwarder-fin-execution.json)
records unchanged production inputs after the Q046 checker merge, 98 checker
test executions across two batches and the passing current Q046 comparison.
Only these two campaign baselines advance: **two unchanged input sets and 29
requiring requalification out of 31**. Q046 revision 24 remains open.

[Schema-3 integration replay at `4975924f`](replay-4975924f-forwarder-fin.json)
passes both scoped campaigns after merging remote `0a545acc`. Its
[record](replay-4975924f-forwarder-fin-execution.json)
retains the rejected earlier push, 46 rerun checker tests and the policy-only
S03 re-derivation. The original build/capture identities remain unchanged;
the two tested baselines advance again.

Aggregate `verify_evidence.py` passes forwarding and next rejects stale S03
refresh-inventory source bindings. Other campaigns, independent review, MC/DC
and slice acceptance remain open; the aggregate gate has not passed.

At incoming `0a545acc`, the schema-3 projection was tested against the older
`1618ca97` forwarding cohort and rejected 31 changed production paths. Its
reported uncommitted production edits belonged to that separate working tree.
The isolated candidate here retains the fresh `e3355cf2` cohort and has no
production edits. Schema 1 and 2 captures keep their original interpretation.

Forwarding now binds each recorded helper digest to the producer commit while
the snapshot validator separately checks the committed current verifier.
Offline provenance-helper changes can therefore replay historical schemas;
workload collectors, Rust test helpers and fixture inputs still require exact
producer/current digests. Both campaign input registries continue to include
the current verifier, so a policy change still requires a new scoped replay.

## MI-003 pinned-original active FIN at `74dd6c9e`

After merging remote `9b5702f0`, [FIN snapshot replay at `2a8b6f64`](replay-2a8b6f64-fin.json)
passes with the stricter runtime-freshness policy. All 98 affected Python tests
pass again; [validation](replay-2a8b6f64-fin-execution.json) records
the scope. Only the FIN campaign baseline advances. EDE diagnostics remain
unadjudicated; the earlier UDP private-artifact replay gap remains open.

[Snapshot replay at `7eab89f6`](replay-7eab89f6-fin.json)
passes `s05-doh-fin-explicit-comparison`. The selected UDP destination checker
fails on a missing private build log before raw profile replay; this is a
local-artifact replay gap, not an observed UDP regression. The
[execution record](replay-7eab89f6-fin-execution.json) retains that
failure and an earlier disk-full checkout attempt. Tracked-input freshness is
**two unchanged and 29 requiring requalification out of 31**; other campaigns
were not replayed. Making the UDP raw replay portable remains open.

The registry now has 31 campaigns, including
`s05-doh-fin-explicit-comparison`, baselined at the paired publication commit.
This adds replay for the measured explicit-route scope without advancing other
campaign baselines or adjudicating the missing EDE diagnostics.

The [paired explicit-route comparison](../s05/doh-fin-comparison-74dd6c9e/README.md)
verifies 12 isolated processes: 72 replies, 48 complete POSTs, 12 TCP write-half
shutdown commands and 24 silent warm reads across TLS 1.2/1.3 and original,
Rust default and Rust reuse. Four originals were frozen before eight candidate
captures. Answer, work and shutdown ownership assertions pass; all eight Rust
FIN failures lack the original EDE 0/13 diagnostics. This is an open Q033 /
`S05-FORWARD-003` compatibility finding, not an accepted improvement.

Capture source `74dd6c9e` and daemon build `89252587` have identical complete
runtime snapshot objects. The previous 1,500 DoH executions, 1,290 workspace
passes, 16 ignores and Rust 1.99.1 locked offline checks are reused evidence,
not new executions. New semantic replay and eight comparator tests pass.
Exploratory no-FIN mutants reject deadline completion in original and reuse
modes; exact early source/artifact hashes were not recorded.

Q033 revision 32 remains open. Native-route/reset/trust original counterparts,
other boundaries, historical unclassified receive outcomes, MI-009 client FIN,
load, MC/DC, independent review and acceptance remain open. The historical
29-campaign counts below retain their original revision scope.

## MI-003 active upstream TCP FIN at `89252587`

The [27 FIN schedules](../s05/DOH-CONNECTION-PROFILE.md#active-tcp-fin-during-an-incomplete-response)
cover explicit and native managed/unpooled default, conditional and named
routes with TLS 1.3 tickets, TLS 1.2 stateful IDs and TLS 1.2 stateless tickets.
Six disabled-resumption controls require full handshakes. Valid DNS DATA
without HTTP END_STREAM remains unpublished before acknowledged TCP write-half
shutdown. Explicit/native failure must precede the declared deadlines.
A no-FIN control fails the timing assertion, so deadline retirement cannot pass.

Unpooled native routes retain Hickory's one replay on a reused connection.
A second incomplete-response FIN on the fresh connection must terminate the
lookup without a third automatic send. The initial fixture left that replay
unanswered; its 16 passes and 11 failures, diagnostic and correction are
preserved in the [record](../s05/doh-tcp-fin-89252587.json). Production code,
retry policy, dependencies and frozen original expectations are unchanged.
The historical unlogged `60218123` and `f6bb6db6` receive errors remain unclassified.

The merged candidate includes `3bec03e0`, `8b00ac85` and `07edaaf8`. All 1,500
fixed-artifact DoH executions and 1,290 workspace tests pass, with zero failures
and 16 ignores. Rust 1.99.1 locked offline build, strict all-target Clippy and
formatting pass. Plan/API consistency, current Q046, 19 Q046 scope tests,
five runtime-source tests and three S04 source tests pass. Q033 remains open.
The [sequential comparison](../s05/doh-reuse-original-comparison/current-89252587/README.md)
retains frozen originals, counts of 1/4/2 and all 24 rejection controls.
Original FIN counterparts, other close/write boundaries, client FIN (MI-009),
broader lifecycle variants, matched load, MC/DC, independent review and slice
acceptance remain open. All 29 campaigns require requalification; none advances.

## MI-003 TLS 1.2 qualification at `dd714f96`

The [TLS 1.2 extension](../s05/DOH-CONNECTION-PROFILE.md#tls-12-stateful-and-stateless-resumption)
adds nineteen schedules: eight stateful session-ID positives, eight stateless
ticket positives and three controls with both mechanisms disabled. Actual peer
protocol/handshake observations distinguish resumption from full authentication.
Shared drivers retain eleven TLS 1.3 schedules and the interrupted-read observer
controls. Explicit and native managed/unpooled reset recovery, native failure
suppression and explicit-only CA reload retain their separate assertions.

After merging `4c827355` and `26a2b3ee`, candidate `dd714f96` passed 960 fixed-artifact
DoH executions and 1,263 workspace tests, with zero failures and 16 ignored
checks. Rust 1.99.1 locked offline build, all-target Clippy and formatting passed.
The [normalized record](../s05/doh-tls12-resumption-dd714f96.json) preserves both
preliminary qualifications, artifact and log hashes, and the Q046/Q047 plan
revision failures and corrections. Q046 revision 22 and Q047 revision 4 remain
open. Plan/API consistency, current Q046, seven Q046 scope tests, five runtime
source tests and two S04 checker tests pass. Production UDP projection remains
identical to `49f7de9a`; the incoming socket changes only split tests. The first
merged workspace failed one resource-fixture no-datagram assertion after
1,214 passes; its unlogged error remains unclassified. Shared deadline-bounded
UDP observation now covers that fixture. Two real-signal controls reject a
one-shot policy with actual EINTR, all three restored observer controls pass,
and twenty fixed resource-counter processes pass 140 test executions. The
record preserves the failed run and both mutation-control attempts separately.

The [sequential comparison](../s05/doh-reuse-original-comparison/current-dd714f96/README.md)
uses four fresh Rust processes and unchanged frozen originals. Counts remain
1/4/2; all 48 client replies match and all 24 comparator rejection controls pass.
Original reset/resumption/reload counterparts remain uncaptured. The older
`60218123` receive outcome stays unclassified. Active-close and socket-write
boundaries, broader ECS/cross-view/native trust variants, matched load, MC/DC,
independent review and slice acceptance remain open. All 29 campaigns require
requalification; none advances its baseline.

## S04 source checks after `6971f6da`

The S04 policy checker keeps each measured source blob pinned to its original
commit and compares current Rust sources through the token-preserving
projection used by Q046. Comment and whitespace edits no longer force a fresh
decision capture; string literals and non-comment code remain significant.
The new source-check regressions accept a comment-only change and reject both
an executable-token change and a literal change.

This does not make the S04 campaign current. Its retained daemon inventory
predates the native UDP retry ownership tests added at `6971f6da`, and the
current feed verifier still rejects that full-runtime source mismatch. A new
current-source inventory and feed decision capture are still required before
the registered S04 campaign can pass. The URL-edit comparison itself passes
with eight processes, 42 settings readbacks, 168 marker checks and eight
rejected offline controls. The
[Q047 disposition review](../s04/Q047-DEVIATION-DISPOSITION-REVIEW.md)
approves only the two measured manual URL edit schedules; Q047 and the full
compatibility deviation remain open.

## MI-003 interrupted UDP observer correction at `9962a029`

A real [interrupted UDP receive](../s05/DOH-CONNECTION-PROFILE.md#interrupted-udp-observations)
failed the explicit-route fixture at published source `b0c51037`. The shared
fixture now retries EINTR within the original deadline, checks queued packets
at expiry and restores the socket timeout. Positive and negative observations
use the same bounded receive policy. Production daemon behavior is unchanged.

Three Linux real-socket controls cover deadline preservation, positive reply
detection after signals and queued data at zero budget. The one-shot policy
fails both signal controls with EINTR. A timeout-resetting retry loop fails by
accepting a late packet. The committed source and fixed-artifact hashes were
restored after the rejection controls. The
[execution record](../s05/doh-udp-observation-9962a029.json) pins those inputs,
failures, corrections and artifact identities.

All 29 DoH-focused tests passed twenty fixed-artifact processes (580 test
executions). All 1,238 workspace tests passed, zero failed and sixteen were
ignored. Locked/offline build, all-target Clippy and formatting passed on Rust
1.99.1. Q046 and six scope tests pass. The
[fresh count comparison](../s05/doh-reuse-original-comparison/current-9962a029/README.md)
retains frozen originals and four new Rust captures: 48 matching replies,
24 cold POSTs, zero warm POSTs and unchanged 1/4/2 connection counts. All
24 comparator rejection controls pass.

The original `60218123` no-reply failure lacked its receive outcome and remains
unclassified; the confirmed EINTR correction does not retrospectively settle
it. Original reset/resumption counterparts, transport/trust variants, matched
load, MC/DC, independent review and acceptance remain open. No campaign baseline
advances; all 29 input sets require requalification at this candidate.

Publication reconciliation merged live `dev` at `628d9977` into `02d50dd0`.
Its new runtime-source boundary test leaves the complete Rust runtime and DoH
capture inputs unchanged from `9962a029`. All five runtime-source tests, the
current DoH comparison and 24 rejection controls, Q046 and six scope tests, and
migration-plan/API checks pass on the merge. Source and linked qualification
digests match. The 580 test executions and 1,238 workspace tests remain bound
to `9962a029`; no additional Rust run is claimed for this reconciliation.

## MI-003 unpooled native recovery at `95232e6b`

Four [additional native HTTPS schedules](../s05/DOH-CONNECTION-PROFILE.md#unpooled-native-reset-and-idle-close)
cover default, conditional and named authority-forwarder routes with
`connection_pool` omitted, plus a ticket-disabled default-route control.
They observe failure suppression, lazy retirement of the failed Hickory
session, authenticated replacement, a subsequent idle peer close and
post-expiry cache recovery. Native TCP owners are sampled separately from
managed reservations; shutdown requires both reports to be quiescent.
Signal samples now consume their report trailer before another sample begins.

All eleven recovery schedules passed twenty fixed-artifact processes (220
schedule executions). All 1,235 workspace tests passed, zero failed and sixteen
were ignored. Locked/offline build, all-target Clippy and formatting passed on
Rust 1.99.1. Q046 and six scope tests pass. The
[execution record](../s05/doh-native-unpooled-95232e6b.json) retains source,
artifact and log identities and the initial failed fixture assumptions.
The [fresh count comparison](../s05/doh-reuse-original-comparison/current-95232e6b/README.md)
retains frozen originals and four new Rust captures: 48 matching client replies,
24 cold POSTs, zero warm POSTs and unchanged 1/4/2 connection counts. The
comparator and 24 rejection controls pass.

One earlier explicit-route no-reply assertion failed at `60218123` without
retaining its receive outcome. Diagnostic runs and the final committed
qualification passed, but the cause remains unclassified. Keep this reproduction
gap open. The record distinguishes it from later filesystem ENOSPC/setup
failures and capacity-preflight stops. Original reset/idle-close counterparts,
active-request closes, broader transport/trust variants, matched load, MC/DC,
independent review and acceptance remain open. No campaign baseline advances;
all 29 registered input sets require requalification at this candidate.

Publication reconciliation merged live `dev` at `b3183cdb` into `f6f1b46b`.
Incoming CNAME/feed reference tools and documentation leave the complete Rust
runtime and this DoH case's producer inputs unchanged from `95232e6b`. The
current-source count comparison, all 24 rejection controls, native record/source
digest checks, Q046 and six scope tests, and migration-plan/API checks pass on
the merge. The 220 schedule executions and 1,235 workspace tests remain bound
to `95232e6b`; no additional Rust run is claimed for this reconciliation.

## MI-003 native and explicit TLS 1.3 recovery at `d30a3e5b`

Seven [real-peer schedules](../s05/DOH-CONNECTION-PROFILE.md#tls-13-resumption-and-native-pooled-route-recovery)
passed 20 executions of fixed test/daemon artifacts: 140 passing schedule
executions, with unchanged hashes after every run. They cover explicit
full/resumed and ticket-disabled full/full reconnects after valid DNS DATA
without HTTP END_STREAM; native pooled default, conditional and named routes
with one-second failure suppression, independent-key recovery and post-expiry
cache publication; and old-certificate rejection after a resumed explicit
session followed by CA-only reload. Handshake kind is observed directly from
rustls. Native UDP guards at the HTTPS port and unused route each consume an
injected positive datagram before asserting zero traffic. Endpoint capacity
remains one and all managed/peer owners retire at labelled shutdown.

After merging the shared-reply cache optimization, all 1,231 default workspace
tests passed with zero failures and 16 ignored checks. Locked/offline build,
all-target Clippy and formatting passed on Rust 1.99.1. Q046's refreshed pair
and all six scope tests pass. The [execution record](../s05/doh-native-resumption-d30a3e5b.json)
retains source, binaries, asserted transitions and log identities. It records
the initial fixture's missing HTTPS-port UDP guard as a coverage gap, not an
observed product failure or a measured zero.

The [fresh sequential comparison](../s05/doh-reuse-original-comparison/current-d30a3e5b/README.md)
retains both frozen originals and adds four new Rust captures: 48 matching
client replies, 24 cold POSTs, zero warm POSTs and 1/4/2 connections for
original/default/reuse. The comparator and 24 rejection controls pass.
Original reset/resumption counterparts were not captured. Unpooled native, TLS
1.2, ECS/cross-view and native trust variants, immediate FIN, other socket-write
failures, matched load, independent review, MC/DC and slice acceptance remain
open. No registered baseline advances; all 29 input sets require
requalification at this source.

Publication reconciliation merged live `dev` at `20b369ad` into `21d0d5b0`.
Incoming ECS/cache-trial and CNAME-policy evidence changes leave the complete
Rust runtime objects and this DoH case's producer inputs unchanged from
`d30a3e5b`. The current-source DoH comparator, its four test methods (24
rejection controls), migration-plan/API checks, Q046 verifier and freshness
inspection passed after the merge. The 140 schedule executions and 1,231
workspace tests remain bound to `d30a3e5b`; no additional Rust run is claimed
for this documentation and tooling reconciliation.

## Shared reply cache at `7581a177`

The explicit-peer forwarder now shares immutable answers across fresh and
stale readers. The [Q046 replay](Q046-NATIVE-SOCKETS.md#shared-cache-replies-at-7581a177)
records the byte accounting change and two new isolated trials. The
[MI-003 comparison](../s05/doh-reuse-original-comparison/current-7581a177/README.md)
retains the original pair and records four new Rust processes. Neither FIFO
eviction nor the default DoH connection policy changed.

On the same Rust sources, the locked Rust 1.99.1 workspace passed 1,224
tests with 16 ignored. Formatting, the offline workspace build and all-target
Clippy passed. Two isolated S15-IO-001 runs each issued 100 warm positive
and 100 warm negative requests in each of two views. The peer counters
did not advance during the 800 warm requests. The injected peer query
failed the control at sample 50. These development builds establish no
throughput or latency result.

The [admission runs](../s05/admission-cache-01302d37/report.json) at
`01302d37` and [cache-state runs](../s05/cache-state-6f9bd889/report.json)
at `6f9bd889` used the same frozen stock parent at `01302d37`. Only Q046
and MI-003 evidence changed between these two commits. Each detached
observer checkout materialized 439 of 5,741 tracked files and rebuilt the
same 12 repository artifacts as stock. Both retained-build audits passed.
All eight admission runs and 52 cache-state runs agreed with the prior
typed outcomes. The latter cover 13 suites, 72 daemon processes and 108
snapshots. [Adaptive forwarding](../s05/adaptive-health-regressions-6f9bd889.json)
passed six physical-peer and nine health tests.

On both the unmodified `70b70444` checkout and `6f9bd889`, the full offline
verifier passed Q045 and Q046, then stopped at the integrated forwarder.
The [recorded build](../s05/integrated-forwarder-c1ee97d7/build.json) binds
an earlier Rust tree. Requalification requires fresh integrated observations.
Independent review, Q042 target inputs, MC/DC and slice acceptance remain open.

## MI-028 dual-stack profile at `6a1f06a3`

The [source-bound profile](../s05/ecs-lookup-profile/README.md) now measures
IPv4 and IPv6 `/24` and `/64` ECS scopes across four view counts and five
per-key scope counts. Two fresh processes reverse family order; each of the 40
workloads has two warmups and seven timed samples. The standalone benchmark is
under `tools/perf`, outside the runtime crate tree. Its recorder writes unique
capture directories and atomically publishes a report only after both runs
validate. The profile verifier and six integrity tests pass; four recorder
tests cover complete dual-stack input, family ordering, non-finite samples and
atomic report replacement.

The [registered Q042 shared-host history replay](replay-6a1f06a3.json) passes
at this candidate. This profile remains a synthetic lookup baseline; no index
candidate, representative daemon workload, production performance claim or
target-host qualification follows. Q042 target inputs remain missing.

## Reconciled DoH publication at `a390bd40`

The [current DoH comparison](../s05/doh-reuse-original-comparison/current-80925c08/README.md)
and all four comparator test methods pass after the incoming campaign/checker
publications are merged. Its complete runtime objects and listed producer
inputs are unchanged from `80925c08`; original observations remain frozen.
Q046 and plan/API consistency checks also pass.

Current input freshness is three unchanged and 26 requiring requalification.
The incoming authority-routing, caller-deadlines, waiter-retry and doq-views
baselines each now detect the five newly added DoH development capture/checker
files under their broad `tools/reference` scope. This is a source-applicability
gap, not an observed response mismatch. Those baselines were not advanced by
this publication. Their earlier executions and the seven-baseline publication
below retain their named source scopes.

## Retry and route checks at `6416ab61`

All seven [selected checks](replay-6416ab61.json) passed after the Q046 update
and the move of the ECS benchmark out of the Rust source tree. They cover
caller deadlines, late retries, native routes, authority routing, DoQ views,
adaptive health and Q042 shared-host history. Only passing checks with
changed inputs advance their baselines. This run covers seven of 29 campaigns.

The [32-process parent](../s05/waiter-deadlines-df0cf46b/report.json)
and [56-process retry run](../s05/waiter-retry-deadlines-228c44ed/report.json)
passed their private audits. All 32 and 56 paired client replies matched
byte-for-byte. The retry comparison recorded 18 upstream DO-bit differences.
The [version 2 schedule](../s05/waiter-retry-deadlines/README.md#twelve-second-worker-replay)
uses the observed 12,000 ms worker default and both late-EDNS response orders.
The [DoQ run](../s05/doq-views-228c44ed/report.json) covers eight processes.
The [route and referral run](../s06/native-integration-228c44ed/report.json)
covers 38. Independent review remains open.

The earlier [full replay at 4c8b6705](replay-4c8b6705.json) passed seven
campaigns. Twenty checks rejected stale runtime fingerprints. One of 43 S05
follow-ups passed and 42 passed only their archive checks. Q042 target-host
qualification remains open. The deployment host, independent traffic generator
and absolute throughput, loss, p99 latency, CPU, memory and recovery limits
have yet to be determined. Historical shared-host results supply no deployment
credit.

The [full replay at ec267967](replay-ec267967.json) passed 26 campaigns on
its earlier source tree. The integrated forwarder rejected stale provenance.
Four S05 follow-ups passed and 39 passed only their archive checks. Q042 was
unqualified. Subsequent commits changed the tracked Rust tree. The earlier
transport inventory, physical profiles and 110,000 bounded UDP fuzz executions
remain evidence for their recorded build. In that image the explicit and
native resolver modes both exercised connection-budget record 17975 in
separate processes. No additional MC/DC pairs or slice acceptance are claimed.

## MI-003 qualification after API documentation changes

The [current `80925c08` qualification](../s05/doh-reuse-original-comparison/current-80925c08/README.md)
retains both original observations from `aaf22e8c` byte for byte and collects
four fresh Rust processes. The producer and original reference binaries are
unchanged. Counts remain 1/4/2 for original/default/reuse, with no warm POSTs,
matching client fields within TTL bounds and zero live peer TLS after shutdown.
Current documentation tests, all-target Clippy, formatting, comparator checks
and 24 rejection controls pass; Q046's refreshed pair and five scope tests
pass. The full 1,223-test workspace run remains recorded at `aaf22e8c`. Incoming
Rust changes are documentation comments and relocation of the optional ECS
example; no production statements changed. All 29 registered input sets still
require requalification. Independent review, matched load and acceptance remain
open; no campaign baseline advances.

## MI-003 pinned-original connection comparison at `aaf22e8c`

The [new original/Rust comparison](../s05/doh-reuse-original-comparison/README.md)
uses one controlled authenticated HTTP/2 peer and the same sequential traffic
for the pinned original with Advanced Forwarding, Rust default and Rust reuse.
Two independent processes per mode resolve four distinct cold names across
two configured client groups, then repeat all names. Each original process
uses one successful TLS connection, Rust default four and Rust reuse two.
Warm reads add no POSTs; all peer TLS owners retire after process shutdown.
All 48 parsed replies match the declared client fields within bounded TTL
aging. The original shares one session across these groups, while Rust keeps
the declared per-view isolation. This explicit count difference remains pending
independent review rather than being presented as original parity or an
advantage over the original.

The source-bound comparator passes, as do four test methods exercising 24
rejection controls. Eight available reference DLLs match frozen manifests
before and after each original capture, and the runner checks four loaded
assembly identities. The [execution record](../s05/doh-reuse-original-comparison/execution.json)
pins producer source, runtime, toolchain, dependencies, artifacts and all six
synthetic observations. The merged candidate passed all 1,223 workspace tests with
16 ignored, all-target Clippy and formatting. Incoming work added an ECS
profiling example, so all six captures were repeated on the changed complete
source snapshot; the production sources and daemon artifact stayed unchanged.
Q046's scoped-source verifier and five regressions pass. No campaign baseline
advances; all 29 campaign input sets now require requalification. Native/resumed-session variants,
immediate FIN, other socket-write failures, matched load, integrated replay,
MC/DC, independent review and slice acceptance remain open.

## Doc-comment source refresh at `827fec39`

Rust doc comments changed in seven files, without runtime code changes. The
Q046 verifier passed on upstream `265e4aea` and rejected the new literal source
bytes at `827fec39`. Two fresh isolated captures restored the scoped comparison:
13 mapped fields, 42 owner checkpoints, 43 candidate and 14 original controls,
plus 24 passing comparator/verifier regressions. The [record](q046-check-827fec39.json)
retains the failing check and corrected runs. The [previous pair](q046-2254d3c6/README.md)
is archived unchanged; original observations and verifier rules remain intact.

Committed-input freshness reports all 29 registered campaigns requiring
requalification both before and after the doc-comment commit. Twenty-seven
campaigns gain changed source paths; this scoped Q046 recapture advances no
campaign baseline. Independent review, wider qualification and slice acceptance
remain open. Earlier checkpoint sections retain their recorded revision scope.

## DoH request-write boundaries at `62763f96`

Two [MI-003 daemon regressions](../s05/DOH-CONNECTION-PROFILE.md#resets-before-post-body-completion)
verify retirement after headers with zero DATA and after one flow-controlled
body byte. They assert pending daemon ownership, no premature reply, SERVFAIL
after reset, no automatic POST replay, explicit retry on a new connection,
warm-cache silence and shutdown quiescence. Each accepts three POST headers
but only two complete DNS bodies across two successful TLS connections.

Together with the four retained reset/trust schedules, all six passed 20
executions of fixed test/daemon artifacts: 120 passing schedule executions,
including 40 at the new boundaries, with unchanged hashes after every run.
The wider DoH filter passed 15 tests, including two byte-witness controls.
All 1,223 default workspace tests passed with zero failures and 16 ignored
checks; locked/offline build, all-target Clippy and formatting passed on Rust
1.99.1. Q046's scoped-source verifier and five scope regressions still pass.
The [execution record](../s05/doh-request-write-boundaries-62763f96.json)
retains the source, artifact and log identities plus the initial fixture's
`SendSettingsWhilePending` failure and corrected acknowledgement ordering.

No production defect was found. Other socket-write failure boundaries,
immediate FIN, native/resumed TLS variants, original DoH counts, matched load,
integrated replay and independent review remain open. No registered baseline
advances; 28 of 29 campaign inputs still require requalification.

## Full registered replay at `2c46096e`

The [full replay report](replay-2c46096e.json) ran all 29 registered checkers
from a detached snapshot of `2c46096ec4e990f6834933a19ef789306de6f2a5`.
Twenty-six checkers rejected retained runtime, producer or source
fingerprints. The S05 follow-up checker reported one pass, zero failures and
42 stale captures whose archive checks passed. Q042 shared-host history passed
with unchanged inputs. Q042 target-host qualification remained unqualified
because six deployment input groups are missing. No response mismatch was
reported and no campaign baseline advanced. These results identify stale
provenance and missing qualification inputs, not measured behavior regressions.

The scoped [Q046 verifier](Q046-NATIVE-SOCKETS.md#current-capture-at-2254d3c6)
also passed against a clean `2c46096e` snapshot: 13 field mappings, 42
ownership checkpoints, 43 candidate controls and 14 original controls.
The [verification record](q046-check-2c46096e.json) pins its command and
result to that candidate. Independent review remains pending. Committed-input freshness at `2c46096e`
remains 28 campaigns requiring requalification and one unchanged, as recorded
in the [freshness report](campaign-freshness-2c46096e.json). These focused
checks do not advance campaign baselines or S01 acceptance.

The focused shared-NAT fairness recovery regression passed on Rust 1.99.1 at
`09b11c12`; its test source is unchanged at `2c46096e`. The later `2c46096e`
commits changed tests and evidence, not production resolver source.

## Earlier full replay at `a0210b19`

The [earlier replay report](replay-a0210b19.json) produced the same campaign
status split before the subsequent test and evidence updates. The corresponding
`09b11c12` [freshness report](campaign-freshness-09b11c12.json) also recorded
28 campaigns requiring requalification and one unchanged.

## DoH reset retirement and trust rotation at `4dfe8d36`

Four [MI-003 process schedules](../s05/DOH-CONNECTION-PROFILE.md#post-resets-and-same-endpoint-trust-rotation)
passed 20 executions of fixed test/daemon artifacts: 80 schedule executions
with unchanged executable hashes after every run. The wider DoH filter passed
12 tests including the DATA byte-witness control. All 1,220 default workspace
tests passed with zero failures and 16 ignored checks, plus locked/offline
build, all-target Clippy and formatting on Rust 1.99.1. The
[execution record](../s05/doh-session-retirement-4dfe8d36.json) binds these
results to the committed source, runtime snapshot and artifact/log hashes.

The schedules verify no automatic POST replay after reset, rejection of a
valid DNS payload before HTTP END_STREAM, same-endpoint CA-only reload with
old-certificate rejection, and queued fresh authentication after an active
old-generation request releases the sole endpoint slot. Q046's scoped-source
verifier and five regressions pass without recapture. No production defect
was found. Earlier request-write/reset boundaries, TLS resumption/native
variants, original DoH counts, matched load, integrated replay and independent
review remain open. No registered baseline advances; 28 of 29 campaign inputs
still require requalification.

After merging the incoming shared-NAT fairness regression, integration source
`e69252ba` also passed all 1,220 workspace tests, with 16 ignored checks, and
all-target Clippy. The first merged run at `fe6ef0f6` failed when an unrelated
transport-counter fixture's UDP read returned `Interrupted`. Its unchanged
focused rerun passed. The fixture now retries interruptions within its
original timeout; all seven counter tests and the final full suite pass.
The execution record preserves both runs and the lack of a deterministic
signal reproduction. Production source did not change after the fixed-artifact
DoH candidate; Q046 still passes and no campaign baseline advances.

## DoH daemon lifecycle at `9ca2dcd5`

Four [MI-003 daemon schedules](../s05/DOH-CONNECTION-PROFILE.md#live-daemon-disconnect-reconnect-and-reload)
passed 20 executions of fixed test/daemon artifacts, with unchanged hashes
after every run: 80 passing schedule executions. Twenty ordinary Cargo-runner
executions also passed. All 1,215 default workspace tests passed, with zero
failures and 16 ignored checks, plus build, all-target Clippy and formatting
on Rust 1.99.1. The [execution record](../s05/doh-daemon-lifecycle-9ca2dcd5.json)
binds the source, artifacts, observations, initial fixture failure and final
verification separately.

The new cases observe shared work after TCP disconnect, peer idle closure,
old/new route generations completing in reverse order, queued ownership after
caller expiry, and explicitly labelled shutdown quiescence. One-connection
endpoint limits and physical peer receipts constrain every schedule. Q046's
scoped source verifier and its five regressions pass without recapture.
No registered baseline advances; 28 of 29 campaign inputs remain stale.
Immediate FIN timing, POST/reset races, trust rotation, original DoH connection
counts, matched load, integrated replay and independent review remain open.

## Live DoH lifecycle and Q046 repeat at `a8413e1b`

The [MI-003 live pool schedules](../s05/DOH-CONNECTION-PROFILE.md#live-cancellation-and-peer-idle-close)
passed 20 independent executions, covering 40 physical TLS/HTTP2 trials.
Cancellation after the full POST and idle peer GOAWAY both recovered with
one endpoint capacity slot, exact peer questions and no duplicate POST.
The same committed candidate passed 1,209 workspace tests, with zero failures
and 16 ignored checks, plus workspace build, all-target Clippy and formatting
on Rust 1.99.1. The [execution record](../s05/doh-pool-lifecycle-a8413e1b.json)
binds these results to source, binaries, lockfile, toolchain and log digests.

The source-tree change invalidated the previous Q046 binding. Two fresh
isolated [Q046 captures](Q046-NATIVE-SOCKETS.md#recapture-after-live-doh-lifecycle-regressions)
restored qualification at the recorded `a8413e1b` revision: 13 field mappings,
42 owner checkpoints, 43 candidate and 14 original controls. All 19 comparator
and two verifier tests passed there. The current publications use the later
`2254d3c6` scoped-source pair described below. No registered campaign baseline advances; 28 of 29 still require
requalification. Original DoH connection counts, daemon cancellation/reload
races, matched-load evidence, independent review and acceptance remain open.

The reconciled `e34b5985` tree repeats all 1,209 workspace tests successfully,
plus build, all-target Clippy and formatting. Its current Q046 verification
uses the incoming `2254d3c6` scoped-source pair, and all 24 comparator/verifier
regressions pass. The execution record retains the historical `a8413e1b`
capture separately from this merged verification.

## Native follow-up refresh at `c2d4fbab`

The [versioned native evidence set](../s05/native-source-c2d4fbab/README.md)
retains all 50 normalized publications from successful workflow `52473903059`.
All 19 native schedules, paired unsolicited ECS and signed-negative validation
passed fresh capture and local current-source comparison at runtime-equivalent
`c072e303`. The signed-negative artifact inputs rejected all ten controls.
The downloaded archive and every publication matched the producer's digests.

This resolves the two failed follow-ups from the earlier native refresh under
the reconciled zero-cap and source-selected DNSKEY-reuse contracts. The
signed-negative bad-denial and bad-NXDOMAIN cases still require two and three
more peer queries than Technitium, respectively; intentional client-verdict
differences and independent review remain open. Historical reports and original
expectations remain intact. No registered campaign baseline advances; the
separate campaign provenance rejections below remain outstanding.

## Current Q046 pair with scoped source freshness

The current [schema-4 Q046 pair](Q046-NATIVE-SOCKETS.md#current-capture-at-2254d3c6)
binds two isolated Rust 1.99.1 captures to
`2254d3c60c6ce16c9a50c41b43dafe9b88799bd3`. Both resolver and listener
deadlines match the original's recorded 10,000 ms window; the terminal flight
is held for 3,200 ms and the original rejoin wire matches. The scoped verifier
passes with 13 mapped fields, 42 native-owner checkpoints, and 43 candidate
plus 14 original controls rejected. Its source guard excludes unrelated
health and the tagged multi-target cap paths outside Q046's one-target
schedule, while changes to listed runtime owners, build inputs and observers
still invalidate the pair. Both captures used distinct network namespaces.
Bootstrap requests, warm-read work, original production defaults, other
transports and cache owners remain outside parity. Independent review and S01
acceptance remain open.

The full replay at `006b7133` below reran all 29 registered checks after the
MI-067 boundary/recovery regressions were added and dev was reconciled. It did
not advance campaign baselines: retained source fingerprints were rejected
and the Q042 target-host inputs remain incomplete.

## Scoped registered replay at `c2d4fbab`

The [selected replay report](replay-c2d4fbab.json) reran the four campaigns
that passed at `5e86237f` but were invalidated by the later MI-067 source
change. All four rejected their retained evidence on source fingerprints:
`native-admission` and `cache-state` found stale producer manifests,
`s05-adaptive-health-regressions` found a stale runtime binding, and
`s05-native-route-pairs` found a changed committed resolver source hash.
These are provenance rejections, not measured response mismatches. No
campaign baseline advanced. Freshness remains 28 of 29 campaigns requiring
requalification, with Q042 shared-host history unchanged and the six Q042
target-host input groups still missing.

## Full registered replay at `e50e693f`

The [full replay report](replay-e50e693f.json) ran all 29 registered
checks from a clean worktree at the latest reconciled `dev` tip. Twenty-six
checkers rejected retained runtime or producer fingerprints. S05 follow-ups
remained stale despite passing archive checks, the unchanged Q042 shared-host
history passed, and Q042 target qualification remained unqualified with six
missing input groups. No campaign baseline advanced. These are provenance
and qualification failures, not measured response mismatches. The dedicated
native-source cohort and the Q046 pair pass separately; neither advances the
registered campaign baselines.

Committed-input freshness at `e50e693f` remains 28 of 29 campaigns requiring
requalification, with one unchanged.

## Full registered replay at `006b7133`

The [full replay report](replay-006b7133.json) reran all 29 registered
checks against the clean merged local `dev` tip. The focused run passed all
three MI-067 cap-boundary and recovery tests, including 63/64-target dispatch
and recovery after rejecting 65 targets.

Twenty-six checkers rejected retained runtime or producer fingerprints. S05 follow-ups
remained stale despite passing archive checks, the unchanged Q042 shared-host
history passed, and Q042 target qualification remained unqualified with six
missing input groups. No campaign baseline advanced. These are provenance
and qualification failures, not measured response mismatches.

Committed-input freshness at `006b7133` remains 28 of 29 campaigns requiring
requalification, with one unchanged.
## MI-029 byte-pressure scan boundary at `5ca9deca`
The [candidate regression](../s05/cache-maintenance-boundary-5ca9deca.md)
repeats byte-pressure admission with an expired answer at every FIFO position
from 0 through 16. Positions 0–15 are reclaimed within the bounded scan;
position 16 takes the verified FIFO fallback. Each run checks expiry/FIFO
counters, the byte ceiling, order consistency and exact retained charge.
The Rust 1.99.1 resolver library suite passed 163 tests with one ignored;
the daemon forwarding integration suite passed 62 tests. Formatting and
resolver/daemon all-target Clippy passed. These candidate tests do not provide
new original-server comparison, performance, MC/DC or independent-review
credit. Committed-input freshness at `5ca9deca` remains 28 of 29 campaigns
requiring requalification and one unchanged; no baseline advanced.
## Combined current checks at `889f6ffc`
The [MI-029 regression](../s05/cache-maintenance-boundary-5ca9deca.md) remains
in the merged tree with the latest MI-003 DoH lifecycle tests. The locked
Rust 1.99.1 resolver library suite passed 163 tests with one ignored, and the
daemon forwarding integration binary passed 66 tests. Formatting, resolver
and daemon all-target Clippy, and the scoped Q046 verifier passed. The Q046
pair still reports 13 mappings, 42 ownership checkpoints, and 43 candidate
plus 14 original controls rejected. `evidence_freshness.py --committed-only`
reports 28 of 29 campaign inputs requiring requalification and one unchanged.
No registered baseline advanced; the full replay is recorded below.

## Full registered replay at `889f6ffc`
The [replay report](replay-889f6ffc.json) ran all 29 registered campaigns
from a clean detached snapshot of the reconciled candidate. Twenty-six
checkers rejected retained runtime or producer fingerprints. S05 follow-ups
reported one pass, zero failures and 42 stale captures whose archive checks
passed. The unchanged Q042 shared-host history passed; Q042 target-host
qualification remained unqualified with six missing input groups. No
response mismatch was observed, and no campaign baseline advanced.

Committed-input freshness at the later `572efac9` tip remains 28 campaigns
requiring requalification and one unchanged. The commits since `889f6ffc`
only update evidence documents and the MI-029 evidence correction; none of
their changed paths are registered campaign inputs. The replay therefore
remains the latest applicable full-registry result. Q046's scoped verifier
and the focused MI-029/DoH tests have their own results above.

## Earlier replay at `5e86237f`

<a name="current-replay"></a>

The [corrected full replay at `5e86237f`](replay-5e86237f.json) ran all
29 registered campaigns in a clean detached snapshot with sparse selection
disabled. Five passed: native admission, cache state, adaptive-health
regressions, native route pairs and diagnostic-only Q042 shared-host history.
Twenty-two rejected stale source or producer bindings. S05 follow-ups
reported one pass, zero failures and 42 stale captures whose archive checks
all passed. Q042 target-host qualification remains unqualified with six
missing input groups. There were no missing-file errors.

Only the four newly replayed current-source campaigns advance their input
baselines to `5e86237f`. Q042 history retains its diagnostic baseline and
all other baselines remain unchanged. The full request remains 73 ledger
items: implementation is recorded separately from these comparisons,
outstanding timing/owner observations, independent review and acceptance.
The zero-cap legacy readiness mismatch and signed-negative peer-row failure
remain historical observations in the [native follow-up record](NATIVE-SOURCE-13737268.md).
The [fresh native capture](../s05/native-source-c2d4fbab/README.md) passes
the reconciled contracts without advancing these registered baselines.
The corrected diagnostic capture is run `52471061908`; its native step now
correctly reports failure while retaining outputs for the separate signed
step and artifact upload. No assertion was loosened to obtain these passes.


The [native cache capture at `444142c3`](NATIVE-CACHE-444142C3.md) and
[tenth route cohort](../s05/native-route-pairs-444142c3/README.md) passed their
hosted audits and local current-source verifier chains. All 19 route/cache
checker tests passed against the new fixtures in 222.789 seconds. The
[DNSCrypt release repeat](../dnscrypt/SOURCE-REFRESH-444142C3.md) passed
independent rebuild and local source-boundary controls, retaining all 75
site maps and both event digests. The response-margin unit regression and
default all-target daemon Clippy also passed locally.

The [native follow-up publication](NATIVE-SOURCE-13737268.md) installs
46 independently revalidated candidate outputs: eighteen native pairs and
the signed unsolicited-ECS pair. Zero-cap pre-readiness and signed-negative
peer-row checks failed in that run; the versioned `c2d4fbab` refresh above
supplies the reconciled passing comparisons. The workflow's initial
pipeline masked those failures; explicit Bash now propagates them and
failed synthetic comparison inputs are retained for diagnosis.

The [complete replay at `f5cdd6e6`](replay-f5cdd6e6-sparse.json) returned two
passes, 26 failures and one unqualified target-host campaign. The snapshot
inherited sparse selection: seven S05 archive checks could not read omitted
files, so that aggregate is not an archive-verification result. The new
`test_snapshot_materializes_archives_omitted_from_sparse_caller` reproduced
that missing-file failure; disabling sparse selection in the disposable
snapshot restored all seven replay-tool tests while preserving the caller's
selection. A full corrected snapshot replay remains required before using
the new aggregate or advancing campaign baselines.


After the response-margin reconciliation, the runtime at `bf70495e` passed
all 102 tests in five complete daemon integration binaries: 62 forwarding,
20 process, ten admission, three encrypted-sharing and seven transport
counter tests. At the runtime-equivalent `444142c3`, fresh locked offline
Rust 1.99.1 runs passed [six reload](../s05/forwarding-reload-current-444142c3.json),
[fourteen health](../s05/adaptive-health-regressions-444142c3.json) and
[one distinct-EDNS sharing](../s05/resolver-multi-target-option-sharing-candidate-current-444142c3.json)
regressions. The health pointer selects this repeat. Current-source
route/cache and DNSCrypt recaptures are dispatched at `444142c3`; the
expanded native follow-up capture at `13737268` retains normalized
publications and diagnostics. None grants independent-review credit.


### Earlier response-margin checkpoint

The later runtime change `6cc28344`, reconciled through `3deec1bc`, adds
the [configured-forwarder response reserve](../s05/SHARED-WAITER-RESPONSE-MARGIN.md).
The cache, route and DNSCrypt captures at `c2b04fd5` retain that earlier
runtime's scope and require fresh current-source qualification again. Their
new reports preserve successful independent execution and the original
expectations. Seven route-checker tests and all twelve admission/cache
checker tests passed against their source-bound fixture snapshots; the
cache tests completed in 201.551 seconds after relocating their private
The pair supplied at that checkpoint was bound to `6cc28344` and was current for the `c804cb28` merge. The mask-safety correction later changed resolver and daemon source; the scoped current-source pair is now at `2254d3c6`. No registry baseline was advanced for the superseded report.


After merging `origin/dev` at `2afd3329`, the local candidate is
`c804cb28`. The current-source Q046 verifier passes against this merge using
the paired captures bound to `6cc28344`: all 13 mappings remain, with 42
ownership checkpoints and 43 candidate plus 14 original controls rejected.
The verifier confirms that Q046 runtime and observer inputs did not change
between the capture and the merge. The S05 focused regression results below
remain bound to `6cc28344`; the relevant Rust source and tests are unchanged
through `c804cb28`. Input freshness at the merge reports 28 of 29 registered
campaigns requiring requalification and one unchanged. This check did not
advance campaign baselines or constitute a full campaign replay.

The [deadline-default reconciliation](DEADLINE-DEFAULTS-F78DAC80.md) at
`c2b04fd5` supersedes the earlier current-source claims below. Fresh locked
offline runs passed [six reload](../s05/forwarding-reload-current-c2b04fd5.json),
[fourteen health](../s05/adaptive-health-regressions-c2b04fd5.json) and
[one distinct-EDNS sharing](../s05/resolver-multi-target-option-sharing-candidate-current-c2b04fd5.json)
regressions. All 89 tests in the complete forwarding, process and transport
counter binaries passed at the runtime-equivalent merge `c2c355bd`.
Two fresh Q046 captures at `c2b04fd5` retain 13 mapped fields and reject
43 candidate plus 14 original controls. All 19 comparator tests passed.
The health pointer selects the measured repeat; no campaign baseline is
advanced by these local results. At `c2b04fd5`, input freshness reports
28 campaigns requiring requalification and one unchanged.

Hosted Verify run `52466724590` stopped before Rust checks because the
registry omitted the two retained `27f3905a` cache reports. Both omissions
reproduced locally, and adding their paths restored all 22 freshness tests.
The failure is retained as a registry defect, not runtime-test evidence.
Fresh route, cache and DNSCrypt capture runs are in progress at `c2b04fd5`;
their observations must pass audit before any current pointer advances.

Earlier checkpoints retain the tested revision and historical scope:

At `c05032b7`, fresh locked offline Rust 1.99.1 runs passed all 21 focused
forwarding regressions: [six reload](../s05/forwarding-reload-current-c05032b7.json),
[fourteen health](../s05/adaptive-health-regressions-c05032b7.json), and
[one distinct-EDNS sharing](../s05/resolver-multi-target-option-sharing-candidate-current-c05032b7.json).
The health verifier now selects that measured repeat. Its ten evidence
controls passed, and the [focused registered replay](adaptive-health-campaign-3c367b81.json)
passed at `3c367b81`. Only the adaptive-health regression baseline advances
from this run; original comparison, matched load and independent review remain
open. Together with the native route repeat below, freshness now has 26
campaigns requiring requalification and three with unchanged inputs, with no
missing registry paths. Historical full-registry results remain unchanged.

The [native route capture at `532ac03a`](../s05/native-route-pairs-532ac03a/README.md)
passed two executions of cap-zero ECS, unsolicited iterative ECS and all
360 minimized-denial replies. All eight cohorts verified locally, including
the fresh cohort's source, build, process and mutation controls. All seven
checker tests then passed with their fixture pinned to `67749703`.
The [focused registered replay at `f08c3edf`](native-route-campaign-f08c3edf.json)
passed. Only `s05-native-route-pairs` advances its baseline to that tested
revision; the workflow, test fixture helper and fresh report directory are
included in its input inventory. At that checkpoint, freshness reported 27 campaigns requiring
requalification, two with unchanged inputs and no missing paths. The original
cold cap-zero client-echo difference and independent review remain open.

The [runtime follow-up at `69e7d26a`](CI-VERIFY-FE9CC279.md#runtime-follow-up-at-69e7d26a)
passed the corrected lockfile step and every subsequent check through optional
DNSCrypt compilation. The final interoperability replay rejected a stderr
ordering assumption; its reader correction passed five local controls and the
[focused real-peer job](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52457213565/job/162277215724)
for both suites over IPv4 and IPv6 in two passes. The separate ordinary
DNSCrypt decision workflow passed its release replay and paired-sample check.

At `fe9cc279`, the [hosted-suite follow-up](Q046-NATIVE-SOCKETS.md#hosted-suite-follow-up)
corrected two sequential integration-test readers for the new socket record.
All seven transport-counter tests and targeted Clippy then passed locally.
Two fresh isolated Q046 captures retained 13 original mappings and rejected
43 candidate plus 14 original controls. The daemon binary SHA-256 matched
the `7cf91d8e` capture. The successful Resolver trial and three transport
workflows at `3d4a32fd` have their own scope. The [hosted default workspace
suite](CI-VERIFY-FE9CC279.md) then passed 1,202 tests with zero failures and
16 ignored tests at `fe9cc279`. A later stale destination-counter lockfile
was reconciled at `7e0b9730`, followed by two successful isolated handler
replays. Remaining workflow steps are open. CI rejected the stale integrated-forwarder runtime and
DNSCrypt administration decision inputs. The [hosted DNSCrypt refresh](../dnscrypt/SOURCE-REFRESH-4C12875B.md)
then passed capture and independent rebuild, reproducing all 75 source-site
maps and both event digests. Its input fingerprints match `fe9cc279`.
Compiled-occurrence review and affected campaign requalification remain open.


The [native socket ownership extension](Q046-NATIVE-SOCKETS.md) adds real
runtime code at `d0d65d05`, integrated at `efee20a1`, and the stricter Q046
scope check at `7cf91d8e`. Two fresh schema-4 captures retain 13 original field
mappings and reject 43 candidate plus 14 original controls. Native non-pool
UDP/TCP counters are candidate-only observations. The same Rust tree passed
161 resolver tests (one profiling test remains ignored), 26 daemon unit tests,
all eight connection-pool integration tests, and all 21 focused MI regressions.
Default and DNSCrypt-enabled all-target Clippy passed on Rust 1.99.1 with debug
information and incremental compilation disabled. Four DNSCrypt-enabled socket
unit tests passed. The later default workspace result is recorded above; independent review remains open.

The runtime change reopens affected source qualification below. The focused
records do not advance registered campaign baselines or close Q046/S01.
The current adaptive-health pointer selects the `efee20a1` repeat.

### Historical Q046 deadline and ownership requalification at `6cc28344`

The [historical schema-4 Q046 pair](Q046-NATIVE-SOCKETS.md#current-capture-at-6cc28344)
binds two isolated Rust 1.99.1 captures to
`6cc283447127ea5260a43e8682a8f5dde43d3a25`. The iterative candidate sets both
the resolver client and DNS listener deadlines to the pinned original's
10,000 ms, holds the terminal flight for 3,200 ms, and matches the original
rejoin wire. The comparator and
[current-source verifier](../../tools/reference/verify_q046_current.py) pass:
13 mapped fields, 42 native-owner checkpoints, 43 candidate controls and 14
original controls rejected. The candidate's five bootstrap questions and
candidate-only warm read remain separate observations; they are not claimed
as original parity.

The focused deadline comparator tests, resolver limit tests and isolated Q046
lifecycle and listener-default tests passed. The shared-waiter response-margin
correction also passed one process test, five multi-target tests, four
one-second admission tests, two encrypted-sharing tests, one helper test, and
seven transport-counter tests. After removing 37.3 GiB of generated Cargo
artifacts, the complete locked Rust 1.99.1 workspace suite passed at
`c804cb28` with `python3 -B tools/run_workspace_tests.py --workspace
--no-fail-fast` (exit code 0). This supersedes the earlier link failure
caused by insufficient free space. The committed-input check reports 28 of
29 registered campaigns requiring requalification and one unchanged. Q046
did not advance those registry baselines. Broader ownership, MC/DC,
independent review, and S01 acceptance remain open.

At the preceding remote tip `27f3905a`, the hosted [native-cache capture]
(https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52458628093)
passed and retained its normalized admission and cache-state reports. The
hosted [Verify runtime job]
(https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52458627976)
also passed its locked workspace tests and runtime checks. Its separate
evidence job stopped at the integrated-forwarder current-source check because
that retained report names an older runtime; Q046 and Q045 had already passed
in that job. These remote results do not replace the new local Q046 pair.

### Registered replay at `69e7d26a`

The [complete replay](replay-69e7d26a.json) ran all 29 registered checkers
in a clean detached checkout. One passed: Q042 shared-host history, retaining
its diagnostic scope. Twenty-six rejected stale runtime, producer or collector
bindings. These are source-qualification failures, not measurements of a
current behavior discrepancy. S05 follow-ups returned one pass and 42 stale
results whose archive checks passed, with zero archive failures. Q042 target
qualification remained unqualified because six deployment input groups are
missing. Registry freshness reported 28 changed campaigns, one unchanged and
no missing registry paths. No baseline was advanced from these results.

### Earlier registered replay at `143fba4d`

The [detached replay at `143fba4d`](replay-143fba4d.json) ran all 29
registered campaigns. Three passed. No registered input path was missing.
The [earlier replay at `5b3e8045`](replay-5b3e8045.json) passed 27 of 29
on the `c1ee97d7` runtime. Between those two checks the only changes to
the [pinned runtime inputs](../../tools/reference/runtime_source.py) were
the [Q046 integration test](../../crates/tdnsd/tests/q046_resource_comparison.rs)
and its [peer](../../crates/tdnsd/tests/support/q046_peer.rs). The checker
compares the entire `crates` tree, including tests. Earlier captures still
describe their recorded builds.

| Result at `143fba4d` | Campaigns | Evidence and remaining work |
|---|---:|---|
| Passed | 3 | [Native route pairs](../s05/native-route-pairs-90c79f6e/README.md), [adaptive health](../s05/adaptive-health-regressions-47a34919.json) and Q042 shared-host history. These were the only three baselines advanced. The shared-host input change was a [VM108 documentation update](../s15/vm108-cache-c1ee97d7/README.md). |
| Source mismatch | 24 | All 24 rejected an earlier runtime, including the MI-006 UDP fuzz run. Repeat the affected schedules before advancing their baselines. |
| Requalification required | 1 | The original waiter lifecycle passed. The other 42 S05 checks passed their archive controls only. None failed the archive check. |
| Unqualified | 1 | The [Q042 deployment plan](../performance/q042-qualification-plan.json) still lacks six target input groups. |

At `5b3e8045` the S05 split was 24 passed, 19 stale and zero failed.
That included the [nine signed comparisons](../s05/signed-original-e2446ad6/README.md).
The [comparisons-only verifier](../../tools/reference/verify_evidence.py)
now stops at [integrated forwarding](../s05/integrated-forwarder-c1ee97d7/README.md)
on the runtime mismatch. The [route measurements](../s05/EVIDENCE-SYNERGIES.md#route-checker-and-collector)
cover verification and collection costs. They confer no deployment credit.

### Focused checks on the Q046 tree

The locked Rust 1.99.1 repeat at `47a34919` passed all 21 regressions
after the Q046 peer assertion and test documentation changed. The earlier
runs at `881ed37d` and `a6c4c725` covered the same cases before those edits.
The [intermediate Q046 pair](https://github.com/arthurianresolve/technitiumdns-rs/blob/79be7a348926a6e3623ae9c96eef311bb64e4ce9/evidence/material-improvements/candidate-resource-comparison.json)
and [native routes](../s05/native-route-pairs-458cdc94/README.md) at
`458cdc94` include the assertion fix and predate the documentation edit.
The [reload](../s05/forwarding-reload-current-458cdc94.json),
[health](../s05/adaptive-health-regressions-458cdc94.json) and
[distinct EDNS](../s05/resolver-multi-target-option-sharing-candidate-current-458cdc94.json)
repeats at that revision also passed.
The [adaptive-health verifier](../../tools/reference/verify_adaptive_health_regressions.py)
defaults to the `47a34919` repeat. The earlier tree at `0901609b` predates
the Q046 test extension.

| Recommendation | `47a34919` | `881ed37d` | `a6c4c725` | Earlier run | Still open |
|---|---|---|---|---|---|
| MI-067 | [6 passed](../s05/forwarding-reload-current-47a34919.json) | [6 reload tests](../s05/forwarding-reload-current-881ed37d.json) | [6 passed](../s05/forwarding-reload-current-a6c4c725.json) | [`0901609b`](../s05/forwarding-reload-current-0901609b.json) | Original-server reload comparison, performance threshold, MC/DC and independent review. |
| MI-070 | [14 passed](../s05/adaptive-health-regressions-47a34919.json) | [6 peer and 8 health tests](../s05/adaptive-health-regressions-881ed37d.json) | [14 passed](../s05/adaptive-health-regressions-a6c4c725.json) | [`0901609b`](../s05/adaptive-health-regressions-0901609b.json) | Original-server comparison, matched load, client TTL disposition and independent review. |
| MI-071 | [1 passed](../s05/resolver-multi-target-option-sharing-candidate-current-47a34919.json) | [Distinct EDNS options](../s05/resolver-multi-target-option-sharing-candidate-current-881ed37d.json) | [1 passed](../s05/resolver-multi-target-option-sharing-candidate-current-a6c4c725.json) | [`0901609b`](../s05/resolver-multi-target-option-sharing-candidate-current-0901609b.json) | Independent compatibility review, signed-request parity and original same-client policy-view comparison. |

The [Q046 checker](../../tools/reference/verify_q046_current.py) verified
the [pair at `47a34919`](Q046-WARNING-FREE-REPLAY.md). Two isolated
captures matched all 13 configured-route fields. The comparator rejected
34 candidate and 14 original controls. Both candidate runs preserved the
iterative reply through rejoin and served the warm read without more peer
work. Rust used five bootstrap NS queries and a 2,900 ms deadline. The
original used one and 10,000 ms and did not measure a warm iterative read.
Timeout parity, unmeasured owners and independent review remain open.

For MI-066 the [Q045 rerun at `c1ee97d7`](../s03/multi-interface-udp/README.md#requalification-at-c1ee97d7)
preserved all 16 queried endpoints and matched the retained Technitium
replies from `b044931f`. A prior attempt lacked network namespace access
and produced no observations. MI-068's warm-cache transport runs remain
tied to their cited builds. They establish no latency or capacity limit.

### Reproduction limits

The `9d1187d0` attempt exited 2 when a concurrent rebase changed the
checkout. It produced no valid report. Other attempts exhausted temporary
or Git index storage.
The completed replay used a detached checkout with disk-backed temporary
storage and separate Git metadata. At `8e208c00`, shared memory filled
while S05 was allocating worker semaphores. The [runner](../../tools/reference/verify_s05_followups.py)
now falls back to serial checks only when pool construction returns
`ENOSPC`. The [regressions](../../tools/reference/test_s05_followups.py)
also check that other startup errors propagate and started work never repeats.
A separate replay with a private 4 KiB `/dev/shm` triggered this fallback.
All 43 verdicts matched the ordinary replay in order, including exit 3.

An earlier workspace build exhausted storage while creating the resolver
archive. An empty-cache MI-070 attempt also exhausted storage. The focused repeat used cached dependencies.
A reload filter that selected zero tests earned no credit. The corrected
`--test forwarding_reload` command passed all six. The locked offline workspace
build, formatting and all-target Clippy passed with debug information and
incremental compilation disabled. The [full workspace test attempt](Q046-WARNING-FREE-REPLAY.md#remaining-verification)
ran out of storage during compilation. Independent review and slice
acceptance remain open.

### Historical registered replay at `915bc8ff`

The [detached replay at `915bc8ff`](replay-915bc8ff.json) checked all 29
registered campaigns after the [descriptor reporting change](../../crates/tdnsd/src/main.rs#L1165-L1187)
at `6aea7979`. Of those 29 campaigns, 28 had changed inputs and none had
missing registry paths.

| Result | Campaigns | Meaning |
|---|---:|---|
| Passed | 1 | Q042 shared-host diagnostics verified against their recorded builds. |
| Source mismatch | 26 | Twenty-two checks rejected earlier runtime snapshots. The S03 admission CLI and native ECS checks rejected the changed `tdnsd/src/main.rs`. Cache-state and admission also require their recorded producer scripts. |
| Requalification required | 1 | The original waiter lifecycle passed. The other 42 S05 follow-ups, including the nine signed checks, passed their archive checks only. |
| Unqualified | 1 | The [Q042 plan](../performance/q042-qualification-plan.json) still lacks six deployment input groups. |

Q045 and Q046 run separately. The [archived Q046 comparison](q046-ownership-follow-up.md#archived-configured-route-replay-at-6aea7979)
matched 13 fields in two runs at `6aea7979` and rejected 27 candidate
and 14 original controls. Process-wide descriptor samples remain outside
the paired fields. Independent review remains open. The [Q045 checker](../../tools/transport/check_paired_interface_udp.py)
verified the pinned reports through [`a286832d`](../s03/multi-interface-udp/README.md#connection-pool-documentation-at-a286832d).
All 16 Rust replies preserved the queried endpoints on that build. The
current-source Q045 candidate replay remains open.

The [comparisons-only verifier](../../tools/reference/verify_evidence.py)
passed Q046 and Q045, then stopped at [integrated forwarding](../s05/integrated-forwarder-1618ca97/README.md).
Its recorded runtime differs from `6aea7979`. Rebuild and repeat the
affected schedules before advancing their baselines. The [S03 inventory](../s03/current-refresh-2cb17e64/README.md)
also remains tied to its recorded build.

### Repeating the checks

Run `python3 -B tools/reference/evidence_freshness.py --committed-only`
for the affected files and checker for each campaign. Run
`python3 -B tools/reference/replay_campaigns.py` from a clean checkout
with the reference test dependencies installed to run the checkers
independently. Repeat `--only ID` to select campaigns. The JSON report
separates changed inputs from replay results and names the exact commit.
A failed check leaves subsequent results visible. Exit 1 means at least
one selected check failed, lacks inputs, needs requalification or remains
unqualified. Exit 2 means the replay could not produce a consistent
report. The command never updates baselines or grants release credit.

Use `python3 -B tools/reference/replay_campaigns.py --snapshot` for a long
run on a shared branch. It checks out the clean starting commit in a private
detached worktree, verifies the commit before and after the run and removes
the temporary checkout. The report names that commit even if the original
branch advances. Rerun the freshness check before using it for another tip.
The ordinary command rejects a moving checkout.

## Connection pool documentation at `a286832d`

The [archived Q046 pair](q046-a286832d/README.md) matched 13 mapped
fields. The [adaptive health run](../s05/adaptive-health-regressions-a286832d.json)
passed six physical peer cases and eight unit tests on that runtime.

The [detached replay at `5769b4bf`](replay-5769b4bf.json) repeated all 29
registered campaigns after the [signed reference](../s05/signed-original-1618ca97/README.md)
and [forwarding](../s05/integrated-forwarder-1618ca97/README.md) captures.
The [earlier replay](replay-5e39b54a.json) had two passing campaigns.
Q045 and Q046 run separately from these 29 checks.

| Result | Campaigns | Meaning |
|---|---:|---|
| Passed | 5 | Integrated forwarding, denial handoff and insecure-child completion joined adaptive health and the Q042 historical diagnostics. |
| Source mismatch | 23 | The cache and admission producers still name an older `tdnsd/src/main.rs`. The remaining checks rejected earlier runtime snapshots. |
| Unqualified | 1 | Q042 still lacks six deployment input groups. No independent traffic measurements or approved service limits are available. |

The nine signed comparisons and the original waiter lifecycle passed
within the combined S05 follow-ups. The other 33 of 43 checks passed
against their recorded builds. Those archive results supplied no current-source credit.

## Admission documentation at `e0250dfb`

The admission documentation change at `e0250dfb` changed the Rust source
snapshot. The [nine signed comparisons](../s05/signed-original-ad6263d4/README.md)
and original waiter lifecycle passed on this revision. The other 33 of
43 S05 follow-ups require new candidate observations. Each stopped on a
source mismatch before comparing behavior. The [Q040 review](../s05/RFC8198-REVIEW.md)
still has three differences and seven scope gaps.

The [integrated forwarding replay](../s05/integrated-forwarder-ad6263d4/README.md)
on the same source passed 62 release tests and verified 94 authority
controls, 512 signed ECS replies, 256 selections and 16 denial publications.

At `e1606d00`, a detached replay verified forwarding, denial handoff,
insecure-child completion, adaptive health and the Q042 shared-host history.
These five checks preceded the connection pool documentation change.

## Process descriptor reporting at `0d270f58`

The [descriptor reporting pair](q046-ownership-follow-up.md#archived-candidate-replay-at-0d270f58)
matched 13 fields. At `28cd268a`, 19 individual campaigns passed and at
`cdc4c7c7` their inputs were unchanged. The observations include the
[transport inventory](../s03/current-refresh-2cb17e64/README.md), the
[UDP boundary replay](../s03/udp-boundaries/requalification-2cb17e64/README.md),
the [feed replay](../s04/feed-status/decisions-2cb17e64.json) and
[resolver route pairs](../s05/native-route-pairs-2cb17e64/README.md).
The [caller schedule](../s05/waiter-deadlines-2cb17e64/report.json)
matched all 32 reply hashes and retained ten upstream DO differences.
The [authority handoff](../s06/authority-handoff/README.md) and
[denial handoff](../s05/denial-handoff/README.md) retain their separate
process and peer controls. These results cover the `2cb17e64` runtime.

## After UDP admission and before process descriptor reporting

At `b2bc163b`, **27 of 29** registered campaigns had unchanged inputs
after individual checks. The [native route pairs](../s05/native-route-pairs-7212323b/README.md)
became the 29th campaign. The combined S05 follow-ups and Q042 deployment
remained open. Use the records below only for the daemon containing the
[UDP admission correction](../s15/UDP-ADMISSION-RECHECK.md) at `e3326582`
before the later descriptor change.

| Campaign | Observations on the post-admission runtime |
|---|---|
| [Forwarding](../s05/integrated-forwarder-444c2cfe/README.md) and [signed DNSSEC](../s05/signed-original-444c2cfe/README.md) | 62 release tests and nine signed comparisons passed. The integrated runs covered 512 signed ECS replies, 256 selections and 16 denial publications. |
| [Waiters](../s05/waiter-retry-deadlines-6952ac57/README.md) and [index](../s05/forwarding-index-6952ac57/README.md) | All 32 caller and 56 retry reply hashes matched. Ten and 18 upstream DO differences await review. Ten startup index trials passed. |
| [Cache](../s05/cache-state-7212323b/report.json) and [authority](../s06/authority-handoff/7212323b-report.json.gz) | Thirteen cache-state schedules covered 72 daemons and 108 snapshots. The authority handoff covered 212 processes and 960 referral replies. |
| [Transport](../s03/current-refresh-7212323b/README.md), [policy](../s04/policy-7212323b/README.md) and [UDP](../s03/udp-boundaries/requalification-7212323b/README.md) | The physical replay reconstructed 58 profiles. All 32 policy cases and 18 feed trials replayed. UDP retained 27 EDE and two glue differences. |
| [Q042](../s15/q042-7212323b/README.md) | Before and after admission changed, each series returned 65,070 replies and withheld 100 at the two overload boundaries. Six target input groups remain missing. |

## Before the UDP admission correction

The post-reload candidate used Rust runtime `1029825c`. At `22f5589d`, 26 of 28 campaigns
had unchanged inputs after replay. This includes 25 individually verified
campaigns and one historical performance diagnostic. The S05 follow-up
campaign and Q042 target qualification remain open. Fresh inputs do not
grant independent review, slice acceptance or release coverage.

| Scope | Results and remaining work |
|---|---|
| [Forwarding](../s05/integrated-forwarder-1029825c/README.md) | All 62 locked release tests passed. Five build roles covered 162 processes, 94 live authority controls, 512 signed ECS replies, 256 selections and 16 denial publications. |
| [Waiters](../s05/waiter-retry-deadlines-e4534fe5/README.md) and [startup index](../s05/forwarding-index-1029825c/README.md) | All 32 caller and 56 retry reply hashes matched. Ten and 18 upstream DO differences respectively await review. The library used 26 processes and the index used ten gated candidate runs. |
| [Cache](../s05/cache-state-1029825c/report.json) and [routing](../s06/native-integration-1029825c/report.json) | Thirteen cache-state schedules, eight admission runs, eight maintenance processes, eight DoQ daemons, 38 routing processes and 14 adaptive-health regressions passed their checks. |
| [Authority](../s06/authority-handoff/README.md) and [denials](../s05/denial-handoff/README.md) | The authority replay verified 212 processes. The denial handoff used 52 processes plus 14 iteration controls and eight separate insecure-child daemons. Three differences and seven scope gaps remain. |
| [Transport](../s03/current-refresh-1029825c/README.md) and [policy](../s04/policy-1029825c/README.md) | The inventory, physical copies, process controls and three harnesses were rebuilt. The policy replay covers 32 cases and 18 feed trials. The [UDP comparison](../s03/udp-boundaries/requalification-1029825c/README.md) retains 29 unsigned differences. |
| [Q046](q046-ownership-follow-up.md#archived-candidate-replay-at-1029825c) | Outside the 28 campaigns, two fresh captures matched all 13 mapped fields. The original measurements remain pinned separately to `68857437`. |

Commit `e4534fe5` added the parent reports required by companion collectors.
Their receipts identify that producer separately from the identical
`1029825c` runtime. Earlier checkouts, an interrupted test build, an
incomplete retry run, ungated index attempts and a failed quiescence report
write supply no observations to the passing series. The linked reports
describe the reruns. Private captures remain outside Git.

The [S05 follow-up suite](../../tools/reference/verify_s05_followups.py)
passed four checks on this candidate. The original waiter lifecycle,
authority handoff, denial handoff and insecure-child control passed.
The other 39 rejected earlier runtime bindings before comparing behavior.
All 43 previously passed at `0ffdc971`. Reproduce the complete list with
`python3 -B tools/reference/verify_s05_followups.py`.

The [Q042 loopback history](../s15/q042-fd337d68/README.md) verifies
195,210 replies, plus two separate 4,000-reply warm-cache series. The
[adapter replay](../../tools/transport/verify_udp_history.py) uses the
exact pre-comment source and checks the new file digest separately.
No adapter timings were transferred to the current daemon. The
[version 2 preflight](../../tools/perf/Q042.md) requires a frozen plan
identifier, actual configuration and workload files, and 72 independent
exports for either comparison level. The dedicated reference trial has
not run. Deployment hardware, external traffic generation and service
limits remain undecided. All six target input groups remain missing.

Use `python3 -B tools/reference/evidence_freshness.py --committed-only`
to compare inputs with the [recorded baselines](../campaign-inputs.json).
The S05 follow-up scope includes the registry itself. The report identifies
a committed change limited to that campaign's own baseline separately.
Changes to any other registry data and local edits still trigger a check.

With the 28 campaigns at `bcacabf4`, sharing Git scans across input scopes
reduced Git calls from 39 to 13 for committed inputs and from 94 to 16
including local changes. Both implementations returned identical reports
on the same checkout. Across four alternating local pairs after warm-up,
median times fell from 175 to 65 ms and from 883 to 147 ms, respectively.
The isolated `FreshnessTests` cases took 1.171 s before and 0.822 s after
sharing a seed repository, including interpreter startup and a new rename
control. Each test still uses a private copy. These shared-host diagnostics
provide no Q042 target credit.

### Earlier release results

- The [S02 refresh](../s02/decisions-856e2d6f.json) reproduced all 13 case
  outcomes and branch vectors after the TTL guards moved to lines 103 and
  109. The historical records retain lines 85 and 91.
- [S03](../s03/current-refresh-0ffdc971/README.md) includes the rebuilt
  inventory, listener, admission, HTTP, receive, release, TLS and quiescence
  runs. [MI-006](../s03/udp-boundaries/requalification-1ae0e49c/README.md)
  adds 109 unsigned and six signed socket cases plus 110,000 fuzz executions.
  [S04](../s04/policy-1ae0e49c/README.md) covers 32 policy and 18 feed cases.
- [Integrated forwarding](../s05/integrated-forwarder-0ffdc971/README.md)
  passed all 62 release tests. The companion checks cover [26 waiter processes](../s05/native-waiter-lifecycle-1a97c394/report.json),
  [32 deadline processes](../s05/waiter-deadlines-fc809037/report.json),
  [56 retry processes](../s05/waiter-retry-deadlines-17dca879/README.md),
  [eight admission daemons](../s05/admission-cache-0ffdc971/report.json),
  [13 cache schedules](../s05/cache-state-0ffdc971/report.json),
  [eight maintenance processes](../s05/cache-maintenance-1ae0e49c/report.json),
  [eight DoQ daemons](../s05/doq-views-1ae0e49c/report.json),
  [38 routing daemons](../s06/native-integration-1ae0e49c/report.json) and
  [ten index runs](../s05/forwarding-index-1ae0e49c/README.md).
- [Adaptive health](../s05/adaptive-health-regressions-0ffdc971.json),
  [authority handoff](../s06/authority-handoff/README.md),
  [denial handoff](../s05/denial-handoff/README.md) and
  [child completion](../s05/insecure-child-control/README.md) passed their
  source checks. Seven [Q040 scope gaps](../s05/RFC8198-REVIEW.md#remaining-scope-gaps)
  still require new runtime capabilities.

### S05 follow-ups

At [`4633f709`](campaign-freshness-4633f709.json), four follow-ups passed
and 39 rejected stale inputs. The refreshed [route comparisons](../s05/ROUTE-REPLAY-0FFDC971.md)
retain the frozen original replies and record TTL changes separately.
The [signed reference](../s05/signed-original-36937aa4/README.md) measured
both halves of the expiration second. The [PQ suite](../s05/DNSSEC-REPLAY-0FFDC971.md)
includes a new cross-zone pair after one attempt differed in peer work.

The [default cache at `0ffdc971`](../s05/cache-default-0ffdc971/schedules.json.gz)
covers 13 schedules and 72 processes. The [stale TTL](../s05/stale-ttl-502ece5a/report.json.gz)
and [background](../s05/background-502ece5a/report.json.gz) captures use
the current native budget format. Earlier attempts with the previous
format or an ambiguous expiry window received no credit. The [retry
verifier measurements](../s05/waiter-retry-deadlines-17dca879/README.md#batched-git-reads)
cover only offline checking.

The [Q027 native UDP captures](../s05/RESOLVER-STALE-REFERRAL.md#repeated-native-udp-observations)
at `5cc9549` and `83c70a1` reproduce the stale A, active retry and fresh
replacement in both deadline orders. This resolves the [source mismatch](../PLAN-HISTORY.md#q027-source-check)
for that schedule. Review of the difference from the original remains open.

### Local diagnostics and open decisions

The [mixed-TTL replay](../s15/vm108-cache-0ffdc971/REPLAY-PLAN.md) checked
557,056 replies. Each baseline cycle refetched the hot entry once, and
the candidate refetched it zero times. The [UDP pair](../s15/warm-cache-bb474db3/README.md)
and [four-transport pair](../s15/warm-cache-multitransport-915263b8/README.md)
checked 4,000 timed replies across two views. Both peer-injection controls
failed at sample 50 as intended.

The [three-level plan](../../tools/perf/Q042.md) now defines proposed
reference limits and separate Technitium and Rust acceleration comparisons.
The [two-cache Q027 control](../s05/RESOLVER-STALE-REFERRAL.md#downstream-cache-after-recovery)
measured reuse after upstream recovery. Both stale-answer decisions still
need independent review.

**Q042 target qualification remains open.** No target hardware, independent
traffic generator or absolute limits for throughput, loss, low-load p99,
CPU, memory and recovery time have been selected. Missing limits carry no
numeric value. The relative thresholds in the [Q042 plan](../performance/q042-qualification-plan.json)
cannot establish acceptable service levels on their own.

Before collecting target measurements, record the host and network settings,
agree on absolute limits, pin both builds and declare the workload, pair
order, sample count and uncertainty method. For each phase, verify replies
and independently reconcile sent, received, lost and NIC drop counts.
Have the completed comparison independently reviewed. The [shared-host
checker](../../tools/perf/verify_performance_campaign.py) verifies the archived
warm-cache runs and the six outstanding input groups. It awards zero target
credit. Optional socket acceleration remains deferred.

Q040 independent review, seven capability gaps and all
[92 S05 deviations](../s05/COMPATIBILITY-ADJUDICATION.md) remain open.

## Historical forwarding run at `b739d05e`

All 62 release tests in [forwarding_config](../../crates/tdnsd/tests/forwarding_config.rs)
passed on Linux x86_64 in a fresh loopback network namespace. The run covered
all 61 names in the [previous integrated build](../s05/integrated-forwarder-68857437/build.json)
plus `s05_sharing_001_multi_target_daemon_keeps_distinct_edns_options_separate`.
For `S05-SHARING-001`, both peers received separate options 65001 and 65002.
The first client received SERVFAIL with EDE 0 at its deadline. The second
received `192.0.2.62`.
The [original observation](../s05/resolver-multi-target-option-sharing-reference.json)
retains one request per peer without those options. Independent review of
`S05-MULTI-SHARE-STRICT` remains open.

```sh
unshare -Urn sh -ec 'ip link set lo up
  cargo +1.99.1 test --locked --offline --release -j 6 -p tdnsd --test forwarding_config -- --test-threads=1'
```

The test executable had SHA-256 `48d5eff0377dc8aa57554a05107127e7e0b516d49672208f9a541a08e16a56a4`.
The daemon had SHA-256 `9430c737724ab5fb0312cebe739527c09d8ef40111ac9c6efd962a9c50aec295`.
The [integrated campaign](../s05/integrated-forwarder-68857437/README.md)
became stale after the Q046 resolver change at `8bba0df4`. The current
replay above supersedes this earlier source check. The separate
[S05 diagnostics](../../tools/reference/verify_s05_followups.py) passed the
original waiter lifecycle check and rejected 42 checks for runtime source
drift. Those are source mismatches; the rejected captures add no new DNS
observations.

## Historical forwarding release suite at `0ffdc971`

The locked Rust 1.99.1 `forwarding_config` release suite passed all 62 tests
with zero failures in an isolated loopback network namespace. The source
checkout was `0ffdc97148893ce0499b3dc5fa8cf8a618eeeaee`.

```sh
unshare -Urn sh -ec 'ip link set lo up
  cargo +1.99.1 test --locked --offline --release -j 6 -p tdnsd --test forwarding_config -- --test-threads=1'
```

The test executable SHA-256 was
`1148140b64f27bd98ee5d688d42cfb377e17e936c67f1ee45fcf0d405e3a7b4a` and the
release daemon SHA-256 was
`fa185608dedacb7e6bdeaf1c52e747014d8a615a2c8f9bc5b3dd91d40fdd6431`.
This standalone run includes `S05-SHARING-001`. The broader integrated
campaign was subsequently repeated on the same runtime.

## Historical Q046 pair at `8bba0df4`

The [archived Q046 comparison](q046-8bba0df4/candidate-resource-comparison.json) binds two
fresh Rust captures to source `8bba0df4541e20617d1c130a2b6d35b3242fc034`.
The locked Rust 1.99.1 lifecycle regression passed twice. All 13 mapped
fields matched the retained pinned-original observations; the comparator
rejected 25 candidate and 14 original controls. The pair was captured after
the Q046 poisoned-registry shutdown fix and retains the existing comparison
scope: configured UDP and DoT routes, warm replies, same-stream DoT reuse and
deadline rejoin. The new unit regression confirms that dropping a pool aborts
a recorded worker even when its flight registry is poisoned.

The [committed-input freshness report](campaign-freshness-d88a15b5.json)
records all 28 separately registered campaigns as requiring requalification
at merged source tip `d88a15b5`; Q046 is not separately registered. The
offline Q046 verifier rebuilds the comparison from both committed captures and rejects stale
candidate source inputs. At that checkpoint the broader verifier stopped at the older
integrated-forwarder capture. The [latest Q046 replay](q046-ownership-follow-up.md) passed separately.
Independent review, unmeasured resource owners, decision coverage and S01
acceptance remain open.

## Runtime and campaign freshness

The [committed-input freshness report](campaign-freshness-89345a58.json)
assesses 28 registered campaigns at `89345a58`: two had unchanged inputs and
26 required requalification. This inventory grants no replay, coverage,
review or acceptance credit. Individual historical reports retain their
recorded scope.

At `89345a58`, the Q046 pair from `0b2a9628` still matched its runtime, build
and capture/comparison inputs. Its exact locked lifecycle regression passed
again at that revision; the later `e982e839` and `d023ef45` pairs supersede it.
The adaptive forwarding report remains candidate-only. Its six physical peer
and seven resolver health regressions passed again at that tip, while pinned
original comparison, matched load measurements, independent review and S01
acceptance remain open.

## Prior Q046 candidate pair at `e982e839`

This pair was captured on `e982e839` after S06 authority and ingress changes.
At tip `2858867e`, only evidence and planning files differed from that
candidate; the runtime tree, lockfile, Q046 test and capture/comparison tools
were unchanged. Two fresh processes matched retained pinned-original
observations across 13 field mappings. The comparator rejected 25 candidate
and 14 original controls. This refresh applies to Q046 only and does not close
independent review, unmeasured resource owners, decision coverage or S01
acceptance.

The [committed-input freshness report](campaign-freshness-2858867e.json)
assesses 28 registered campaigns at that tip: 27 required requalification and
one had unchanged inputs. Q046 is not separately registered, so its pair is
documented independently of that inventory.

## Signed denials across adjacent queries

The [MI-022 replay](../s05/minimized-cache/README.md) at `f9919b53` covered
52 questions and 52 local authority controls across four daemon processes.
All 32 warm queries preserved their signed records without peer traffic.
The sibling A lookup succeeded after NS NODATA. The 22 isolated condition
profiles reconstructed from raw counters and passed 22 ordinary controls.
The seven proposed pairs await independent review.

At `f70e6094`, 63 focused checks passed, including 30 rejection controls for
the new reports. A preliminary MSRV filter reused a test executable from
the adapter pilot. After removing that executable, the two focused tests
passed without the extra probe. An empty target directory confirmed 151
passing resolver library tests and one ignored release timing benchmark.
The published condition profiles used their own isolated build directories.

The [integrated forwarding checker](../../tools/reference/verify_integrated_forwarder.py)
passed after the five tool changes. Only that campaign advances its baseline.
The 13 paired cache schedules, both signed integrated runs, 12 plain-retry
processes and 16 encrypted-padding replies also verified. The broad verifier
passed Q045 and forwarding, then stopped at the S03 transport inventory
because its recorded runtime differs. The other 23 registered campaigns
still require requalification.

## Iterative recovery after unsolicited ECS

The [recovery replay](../s05/iterative-recovery/README.md) at `ea623317`
covered four signed chains, 16 client reads and 34 upstream exchanges.
Both S06 named-child tests passed twice. The original observation ends
before the repaired reply. At `d94506ee`, the integrated forwarder replay
and 52 focused checks passed after the three recovery tools were added.
Only integrated forwarding advanced its input baseline. The remaining
23 campaigns still have changed inputs.

## Plain retries, SOA ownership and encrypted forwarding

At `68857437`, two [Q046 trials per implementation](q046-ownership-follow-up.md)
repeated 13 field mappings, configured UDP and DoT rejoin, warm replies,
authenticated stream reuse and a separate deadline schedule. Each Rust run
sampled 35 checkpoints and each pinned original sampled 28. Offline replay
reproduced the candidate reports and rejected 14 original and 25 candidate
mutations. Other socket ownership and independent review remain open.

The [retry and SOA comparison](../s05/retry-and-soa/README.md) records six
differences in 36 paired reads. All six followed unrelated SOA denials.
The Rust single-cache regression also retained the stale A through a
failed refresh and accepted a subsequent covering denial. That sequence
on one original cache remains unmeasured.

The earlier plain retry pair failed the current source and binary checks.
The [new pair](../s05/plain-retry-cache/README.md) used the same two builds as
the [13 default cache schedules and UDP reuse](../s05/cache-default-68857437/README.md).
The [release padding regression](../s05/encrypted-padding/README.md) at
`316f4a59` reproduced the stock daemon digest in an empty build target.
The runtime trees are identical. The [integrated forwarder](../s05/integrated-forwarder-68857437/README.md)
passed all 61 release tests, 94 live authority controls, 512 encrypted ECS
replies, 256 observed selections and 16 denial publications. A first ECS
attempt stopped before measurement because the checkout contained a new
test file. Capture ran from a clean detached checkout of the producer.

The locked offline Rust 1.99.1 workspace passed 1,158 tests with 16 explicit
ignores. The two focused Python suites passed 45 and 42 tests. The broader
offline verifier passed forwarding and stopped at the S03 transport
inventory because its recorded runtime differs. Older passing checks
retain their original scope. No independent review, MC/DC pair, superiority
claim or slice acceptance follows from this replay.

After the committed replay at `b7d30bf9`, only integrated forwarding
advanced its [campaign baseline](../campaign-inputs.json). The committed
input check reports changed inputs for the other 23 of 24 campaigns.
Those campaigns need requalification. Their previous observations remain
available at the recorded revisions.

## Insecure-child completion after the filtering merge

The [independent iterative control](../s05/insecure-child-control/README.md)
at `a0ed595b` verifies parent-side DS provenance, unsigned MX completion,
checked/CD isolation and warm reuse. Four parent-proof profiles run in both
orders across eight fresh daemons: 40 resolver replies, 40 live authority
controls and 104 physical exchanges. Missing closest-encloser, missing opt-out
and positive-DS controls fail checked lookup while remaining inspectable with
CD. The comparator preserves the existing EDE 6 diagnostic after a checked
failure is known. Its earlier erroneous NOERROR assumption remains documented;
no server behavior or capture bytes were changed to repair that comparator.

The [denial handoff](../s05/denial-handoff/README.md) was repeated on the same
frozen executable after merging filtering and dispatcher changes at `ef475e9c`.
It verifies 52 fresh daemons, 142 resolver replies, 142 authority controls and
442 physical exchanges. Three behavior differences and eight scope gaps remain.
Both earlier TTL/SIEVE cohorts retain separate reports, build identities and
historical selectors. Docstrings explain those boundaries and distinguish
unavailable resource samples from measured zero. These controls add no accepted
corpus IDs, MC/DC pairs, deviation approvals or slice acceptance.

The locked offline Rust 1.99.1 workspace run at `a0ed595b` passed **1,149 tests,
zero failures and 16 explicit ignores**. After the documentation and checker
merge at `78157fbd`, all 80 focused evidence, observer, archive, freshness and
deviation tests passed. The full runtime tree is unchanged between those two
commits. The [verification record](../s05/insecure-child-control/verification.json)
binds both results and the frozen build.

The [registered audit](campaign-verification-insecure-child-a0ed595b.json)
at `78157fbd` reports **2 of 24 campaigns passing** and **3 of 43 S05 followups
passing**. One followup is the independent original waiter comparison, rather
than another current Rust qualification. Only the freshly replayed denial and
child-completion campaigns advance their input baselines. The remaining 22
campaigns require refreshed source, harness or runtime evidence. The integrated
verifier stops at the stale S03 runtime inventory. The earlier integrated
forwarder result retains its pre-filtering scope.

Bare recursive-peer referral disposition, the original child-completion and
DNAME redirection comparisons, further alias/negative and iterative variants,
remaining boundary and reconfiguration controls, independent review and
integrated acceptance remain open. RFC 8198 aggressive synthesis stays disabled.

## Bounded SIEVE and forwarding at `7d5d2f89`

The [isolated trial](../s05/sieve-pressure-7d5d2f89/README.md) and
[integrated forwarding campaign](../s05/integrated-forwarder-7d5d2f89/README.md)
cover `7d5d2f89dcd7201ca430e58b6d8a79fca8b5cc06`. The latter verified 57
release tests, 94 live authority controls, 512 encrypted ECS replies,
256 cache selections and 16 denial publications. The broader verifier
now stops at `verify_s03_refresh_inventory` because its runtime source
differs. After the successful replay at `6cfa1a15`, only integrated
forwarding advanced its [input baseline](../campaign-inputs.json). The
other 22 registered campaigns require their own replays.

The initial Q046 comparison correctly rejected Rust captures from
`7d5d2f89` paired with the original capture produced at `c4cf0fc2`.
Two new original processes ran at the same producer revision as Rust.
All 13 mappings and lifecycle results in the [comparison at that revision](https://github.com/arthurianresolve/technitiumdns-rs/blob/6cfa1a150e7674e9427295615eada8ab8d42652c/evidence/material-improvements/candidate-resource-comparison.json)
match the previous pair. Both Rust routes on UDP and DoT returned TTL 60
on release and 59 warm, byte for byte with their original counterparts.
The comparator rejected 14 original and 25 candidate mutations. Offline
replay reproduced all three candidate reports exactly.

Locked offline Rust 1.99.1 workspace checks passed with 1,142 tests,
zero failures and 16 explicit ignores. Formatting, build, strict all-target
Clippy and workspace Rustdoc passed. The 42 forwarding, signed ECS,
freshness and deviation checker tests passed. No coverage, review or
acceptance decisions follow from these functional checks.

## Earlier Q046 configured routes and cached wire TTLs

The [previous comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/8c979694c19a07b9e204128550c8b15726cbe551/evidence/material-improvements/candidate-resource-comparison.json) was produced at
`c4cf0fc22e69a5b6c1b0d476974a0cd62fe238d0`, including remote `071615a3`.
Both sides ran twice after the merge. The first pair at `5f203344` passed
before the DNAME changes arrived. Its in-progress workspace build was
interrupted and the combined tree was rebuilt and retested.

The [original observer](original-resource-reporting/README.md) recorded 28
phases per trial. Each Rust capture contains 35 checkpoints across the
four configured peer schedules and a separate deadline schedule. The
[offline replay](q046-ownership-follow-up.md#reproduction) reproduced the
comparison and both candidate reports byte for byte. It rejected 14 original
and 25 candidate mutations, including a queued iterative retry attributed
to the wrong window and the earlier warm TTL of 60. The [TTL change](q046-ownership-follow-up.md#cached-reply-ttls)
now gives 59 on the same warm schedule as Technitium.

On Rust 1.99.1, the locked workspace build, formatting and all-target
Clippy with warnings denied passed. The socket-safe locked offline workspace
run passed **1,136 tests, zero failures and 16 explicit ignores** with
`CARGO_PROFILE_TEST_DEBUG=0` and `CARGO_INCREMENTAL=0`. Rustdoc for
`tdns-wire` and `tdns-resolver` passed with warnings denied. The 17
deviation and freshness tests passed.

The 23 campaigns in [the registry](../campaign-inputs.json) all require
requalification at this revision. The integrated verifier stops at the
archived forwarder's runtime-source check. The earlier DNAME and VM108
records below retain their own scope. Q046 does not grant campaign,
decision-coverage or slice acceptance credit. Review of the corrected
observation, unmeasured owners and S01 acceptance remain open.

## Authenticated positive DNAME correction

Runtime `6f3bb89a` fixes the independently reproduced synthesized-CNAME failure.
The [correction record](../s05/dname-resolution/README.md) retains the exact
pre-fix source plus regression overlay and its three failures. Six signed
regressions and the canonical wire test pass after the correction. The final
socket-safe workspace run passed **1,134 tests, zero failures and 16 explicit
ignores**; locked offline workspace build and strict all-target Clippy passed.

Both [current denial handoff](../s05/denial-handoff/README.md) schedules passed:
52 fresh daemons, 142 resolver replies, 142 live-authority controls and 442 peer
exchanges. Positive DNAME replies now authenticate cold and warm, using six
cold exchanges and zero warm exchanges. The separately pinned pre-fix report
retains SERVFAIL and 444 exchanges. Three other behavior differences and eight
scope gaps remain; this supplies zero accepted corpus IDs or independent
approvals. The full authority-route cohort still needs its own fresh capture.

The [complete registered audit](campaign-verification-dname-6f3bb89a.json)
reports **1 of 23 campaign checks passing**. Its S05 followup audit reports
**2 of 42 passing, 40 open**; the second pass is the independent original
waiter comparison, not another current Rust qualification. Only the freshly
qualified denial handoff advances its input baseline to `bfe80264`, including
the separately pinned pre-fix report. The freshness check leaves all other
22 campaigns requiring requalification.

Three historical checkers initially read the newer denial build through a
shared catalog. Their build and baseline pins now belong to their own recorded
cohort. Historical replay works again, while default verification still
rejects changed current source. Nineteen archive, source-guard, signed-comparison,
followup and register tests pass, as do 29 handoff/source-scope tests. Those
repairs grant no current credit to historical captures.

Before a broad recapture, continue the independent insecure-child completion
control and remaining DNAME alias/negative and iterative variants. The original
DNAME redirection observation, independent review, compiled decision coverage
and integrated acceptance remain open. RFC 8198 aggressive synthesis stays
disabled. The passing checks above cover their stated scopes only.

## Q046 ownership merge and resource Rustdoc

The candidate now includes remote `c9143453`, whose Q046 ownership tests change
the full Rust crate tree. Resource API doc comments also change that source
identity. Runtime-bound qualifications must be repeated for the merged tree;
the passing totals below describe their recorded earlier revisions. No report
or producer identity has been relabelled to satisfy a current-source guard.

The [denial/lifetime tranche](../s05/denial-corpus-68dc24e0/README.md) passed all
three verifiers before the merge. Refreshed authority and denial handoffs at
`94f86e40` passed their verifiers, with 212 and 52 fresh processes respectively.
The 26 focused denial/lifetime tests and 48 handoff tests passed. That pre-fix
handoff reported four behavior differences, eight scope gaps and zero newly
accepted IDs. Its passing verifier did not close those findings.

The complete [new VM108 attempt](../s15/vm108-cache-68dc24e0-excluded/EXCLUDED.md)
matched all 557,056 replies and retained its original plan and builds. It is
excluded from performance qualification because task verification tests
overlapped the timed run. The earlier attempt with incorrect build provenance
also remains excluded. A new complete comparison needs the stable current
runtime and the original measurement conditions.

Rustdoc now explains monitor lifetimes, overlapping accounting domains,
unavailable samples and the limits of quiescence. Locked offline Rust 1.99.1
documentation for the resolver and transport crates passed with
`RUSTDOCFLAGS='-D warnings'`; workspace formatting and whitespace checks passed.
These are documentation checks, not fresh runtime or coverage qualifications.

## Earlier qualified cohort

The Q046 regression (`68dc24e0`) changed the full Rust source tree and required
fresh runtime-bound evidence. Current synthetic report archives and qualifier
pins retain prior archives separately; historical producer identities were not
relabelled. The current optimized S03 cohort was built at `e36353e1`.

The quiescence-copy campaign was produced at `791de32c` and passed 48 fresh
ordinary/instrumented processes. Its executable-specific record IDs, negative
controls and coverage limits are documented in
[the reconciliation record](../s03/current-refresh-68dc24e0/QUIESCENCE-COPIES.md).
The producer and verifier document the distinct copies, source bindings,
shutdown/report counts and lack of accepted MC/DC credit.

[Integrated-forwarder requalification](../s05/integrated-forwarder-68dc24e0/README.md)
now passes completely: five distinct executable roles, 94 local authority
controls, 512 signed ECS replies, 256 cache selections, 16 denial publications
and 57 release integration tests. Both ordinary explicit-forwarder repetitions
match the frozen functional outcomes. No host timing/RSS field qualifies a
performance claim.

[Five signed cache campaigns](../s05/cache-signed-68dc24e0/README.md) were fully
recaptured at `c15e7385`: 776 fresh resolver daemons plus the separate iterative
and DNSCrypt startup-admission controls. [Default-feature cache and UDP reuse](../s05/cache-default-68dc24e0/README.md)
added 80 fresh daemons. Normalizers and exporters reproduced and audited the
published bytes. The rejection suites cover wrong features, changed compiled
roles, reused artifacts, missing observations and incorrect cache selections.

The earlier candidate `fb8e0476` included remote `f2a3d5e6` and the initial
original-server resource telemetry. Its native retry interpretation has been
[superseded](original-resource-reporting/README.md#why-the-native-repeat-observation-changed).
The new paired observations are recorded separately above.

The [latest registered verification record](campaign-verification-3b52ea51.json)
at `3b52ea51` has **22 of 23 campaign checks passing**, including the new S04
policy/feed checker. The [preceding record](current-campaign-verification.json)
retains its own tested revision. The separately registered followup campaign
remains open; its audit at `fb8e0476` ran all 42 S05 checks: **9 passed,
33 rejected stale runtime source bindings**. VM108 is the first remaining
followup. These require genuine fresh capture, not source relabelling. The
broader followup checker is now registered separately, so a scoped campaign
pass cannot conceal those failures. The full evidence gate retains its own
requirements and stopping point.

The first complete-gate rerun exposed an additional stale S04 CNAME dependency
and feed executable. [S04 reconciliation](../s04/policy-68dc24e0/README.md) now
passes: a new CNAME MSRV/instrumented run, exact unchanged inputs for the other
three policy reports, and 18 fresh feed cases tied to the current compiled
inventory. Historical producer identities and rejected condition paths remain
explicit. The next complete-gate rerun advanced to a stale native ECS zero-cap pool-source
binding. Two fresh current-source passes then matched the unchanged no-client
and explicit-client routes in four distinct daemons; their new synthetic wire
projections and pair metadata are separately pinned. Earlier observations keep
their historical scope. The complete evidence gate has not yet passed.

The VM108 attempts described above supersede the earlier in-progress status.
Neither supplies a current performance qualification; the remaining followups
still require their own complete captures and source-bound checks.

This checkpoint does not close S05/S06 acceptance, independent review, pending
deviations or complete decision coverage. RFC 8198 aggressive synthesis remains
disabled. The workspace test environment correction and its successful locked
MSRV test, build and Clippy evidence are recorded in
[TEST-ENVIRONMENT.md](TEST-ENVIRONMENT.md).

## DoH response-phase repair and real feed schedules

The response-phase repair runtime at `1e94fd09` is now published through merged
`dev` `5957fe79`. The [native FIN qualification](../s05/native-doh-fin-7547fce7/README.md)
retains a reused-original cohort and a later fully fresh merged-input cohort.
The latter has four original processes, eight Rust processes, 84 matching
client replies, four POSTs and one FIN per run. DO mismatch and other boundaries
remain open. All 134 forwarding tests and 1,312 workspace tests passed (16
ignored, 101 groups), along with Clippy, formatting and local plan/API checks.
The 11 obsolete forwarding-fixture failures and the earlier guard failure remain
identified. Post-merge native replay and 17 publication tests passed. The native
FIN campaign baseline is advanced to `5957fe79` after this requalification;
historical omitted-port and five-POST observations remain frozen.

The [S04 schedule archive](../s04/feed-schedule/README.md) records two real-hour
runs per implementation, a separate original automatic warm-start pair and
separate five-second Rust observer controls. Eight original and eight Rust
processes are distinct; only four of the Rust processes belong to hourly runs.
Twenty new tests and all 35 feed comparison tests pass; 29 freshness tests pass.
Original retention/automatic comparisons still replay in the verification venv.
The original aggregate clock reset, Rust canary startup request and historical
pre-readiness counting gap stay visible. The new collector records startup
counts; short controls do not retroactively fill hourly measurements or confer
hourly credit. Q047 periodic-plus-edit, S09 transactions, original internal
per-feed clocks, current whole-runtime integration and independent review remain
owning work. No slice is newly accepted.

At `0daf5ba8` plus the normalized publication changes, registry freshness reports
one unchanged-input campaign (native DoH FIN), 31 needing requalification and
zero missing inputs. This is an input check, not 31 reproduced regressions.
Q046's first current-source refusal is
`vendor/hickory-resolver/Cargo.toml` after the standalone harness repairs; actual
body-repair runtime changes also need their owning physical requalification.
The refusal is retained without a source-scope waiver. The hourly feed binary
remains the actual `43209121` build, not the current whole runtime. The
[feed qualification](../s04/feed-schedule/qualification-0daf5ba8.json) binds the
recorded producers, model/test source hashes, commands/results and retained log
hashes. The full material-improvement objective remains incomplete.

## Held periodic-edit observer and additional Q046 pair at `23cf44db`

The [new original observer/model](../s04/feed-schedule/PERIODIC-EDITS-PLAN.md)
was committed before its observations. Ten explicit manual-control runs now
pass in 20 fresh original processes: 136 readbacks and 100 HTTP requests, with
all 126 common readbacks matching the previous original overlap corpus within
its existing asynchronous-disable bound. The
[normalized control publication](../s04/periodic-edit-controls-23cf44db/README.md)
receives no hourly credit. It preserves old observations, exact cache/validators,
per-source HTTP order and the original's late obsolete publication. Twenty-two
new rejection tests and all 57 feed comparison tests pass.

Ten separate real periodic-edit trials are running from a frozen sparse
producer at `23cf44db`. They use the unchanged one-hour reference timer and no
force refresh before expiry. All five modes have two independent instances.
Their normalized partial checkpoints retain waiting state and any first
subsequent discrepancy. A started or still-live collector does not qualify
hourly results, independent review or S04 acceptance. The actual terminal
observations remain owning work.

The [additional Q046 pair](q046-23cf44db/README.md) performs two fresh locked,
offline MSRV captures after the DoH repair and standalone supplier-harness
changes. Each checks 42 samples; 13 original mappings match, 25 owner fields
remain candidate-only, and 63 candidate plus 14 original controls reject.
The former `dab34453` publication is archived unchanged. Concurrent incoming
`dev` supplied a fresh `bb7b3d53` pair; its current registration is retained,
with the additional pair separate. All four fresh captures match the existing
stable lifecycle/ownership projection after excluding distinct source and
executable identities. Runtime inputs are equivalent at reconciled `863d9a29`.
Current Q046 source verification passes without a policy exception; the earlier
manifest refusal remains recorded by log digest.

Post-merge verification passes 73 Q046 tests, 57 feed comparison tests and 17
DoH publication tests. Current native FIN replay checks every retained cohort.
Formatting and local migration/API consistency checks pass. The native FIN
input baseline advances to `863d9a29` after that replay, preserving all prior
source identities. Input freshness then reports one unchanged campaign,
31 requiring requalification and zero missing registered inputs. These are
input classifications, not 31 reproduced regressions; private artifact and
runtime checks retain their own requirements. The incoming campaign reruns
and their failures/limits remain separately recorded. This work supplies no
new performance, MC/DC, independent-review or slice-acceptance credit.

## Current transport, resolver and signed replays at `02db693f`

The [clean replay](replay-02db693f.json) passed 30 of 32 campaigns.
The registry compares inputs to older baselines. Its input labels remain
separate from the results of running the checkers on this revision.
All nine signed Q027 and Q040 checks passed, including the
[separate original driver builds](../s05/signed-original-a270ccb1/README.md).
The S05 group reported 11 current passes, 32 stale captures with passing
archive checks, and zero hard failures. The target-host Q042 check remains
unqualified with six missing input groups. VM108 identifies the machine for
the descriptive S15 cache experiment only.

The full offline gate separately misclassified the archived `a821a036`
UDP destination report as a glue decision. It has six release pairs.
The destination campaign passed with its retained binary and profiles.
The supplement inventory now pins that archive and the new `561c75f8`
report separately. Neither run supplies independent review or new accepted
coverage credit.

## Full replay and first fresh parent at `4ee10ea6`

The [complete registered replay](replay-4ee10ea6.json) ran all 32 campaigns on
a clean `4ee10ea6` checkout. Six passed, 24 failed current runtime-source
bindings, one returned archive-passing/requalification-required status, and
target-host qualification remained unqualified with six missing target inputs.
This preserves the full failed run; it does not turn source refusals into
runtime regressions or silently close followup/deployment requirements.

The first failed campaign, native caller lifecycle, now has
[fresh stock/observer builds and measurements](../s05/native-waiter-lifecycle-4ee10ea6/README.md)
at that exact commit. All 26 isolated processes and 2,128 direct observations
pass against unchanged inputs. The raw audit matched actual executables,
compiler artifacts, every log and exactly the two allowed test-only overlays.
Eighteen rejection/regression tests pass; the current-source verifier retains
the prior `7664bbfc` parent as an immutable archive. No source binding was
relabeled or weakened. The qualification remains Linux library/default-feature
scope, with no daemon socket, performance, release coverage, independent-review
or slice-acceptance credit.

Unused old task-owned workspace test executables were retained in chunked
archives. Every decompressed member was rehashed before its unused cached
original was unlinked; live executables, source, unrelated targets and raw
reference state were left intact. The subsequent stock/observer build completed
with the original locked/offline MSRV recipe. The ten frozen real-hour Q047
periodic-edit trials continue separately and remain unqualified until terminal
execution and comparison.


The native lifecycle reconciliation also retains the incoming `6e772bdb`
matrix. Both 26-process matrices now require current source qualification;
52 process identities are distinct. Twenty-one rejection/regression tests
pass, including mandatory additional digest checks and refusal to downgrade
the additional matrix to archive scope. The primary report still returns its
26-process count. This preserves both executions without changing their
producers or granting additional ownership, performance or acceptance scope.

## Reconciled registered replay at `6a29ef78`

The [full replay](replay-6a29ef78.json) verifies all 32 registered campaigns
on the clean merged candidate: **30 passed**, one requires requalification,
and target-host qualification remains unqualified. The [qualification record](replay-6a29ef78-qualification.json)
preserves the initial missing-private-artifact refusal, copied artifact scope,
all prior baselines and retained log hashes. Only the 30 passing campaigns
advance their input baselines to the tested commit. This does not reidentify
any capture producer or change expected results.

The separate S05 followup campaign has 11 current passes and 32 stale captures
whose historical archive checks pass. Six target-host inputs remain missing.
Neither unresolved campaign receives a new baseline. The scoped
[lifecycle replay at `b307aee6`](replay-native-lifecycle-b307aee6.json)
also passes with unchanged inputs before the later evidence merge.

Postmerge checks passed 21 native lifecycle, 11 DoH publication and 57 feed
comparison tests, Q046 current verification, local migration/API consistency
and MSRV formatting. The freshness inventory initially failed to recognize
the second current lifecycle matrix. It now enumerates every additional
current pair, requires separation from archives and covers all recorded build
dependencies; all 30 tests pass after correction. The failing run is retained
by hash. Formal slice acceptance and independent review remain open.

## Completed original periodic-edit trials at `23cf44db`

The [real-hour publication](../s04/periodic-edits-23cf44db/README.md) completes
all ten original trials without restart: twenty additional distinct processes,
726 readbacks and 100 HTTP requests. All observations match the independent
model committed before capture. Waits are 3,599,998–3,600,011 ms; all 600 waiting
readbacks retain OLD and exactly two startup requests. The held periodic body
can still overwrite newer original state after edits. Exact cache/validators
and CURRENT/304 restart recovery remain observed.

The new offline verifier replays the separate manual controls and all 136
common readbacks, explicitly distinguishing the trigger commands and retaining
the prior asynchronous-disable bound. All hourly PIDs are distinct from manual
controls. Thirteen additional controls bring the feed comparison suite to
70 passing tests. Current S04 policy replay, 30 freshness tests, four evidence
runner tests, twelve campaign runner tests and local plan/API checks pass.
The registered S04 and integrated evidence paths now require this publication.

[Qualification](../s04/periodic-edits-23cf44db/qualification.json) binds the
actual retained images, controller, raw log hashes and normalized observations.
Private raw state remains outside Git. Q047 advances to revision 10 but remains
open: current Rust daemon scheduler/API parity, S09 transaction work, structural
coverage and independent deviation review remain owning obligations. This
closes the missing original periodic-plus-edit observation only.

The [postmerge replay at `014a576b`](replay-014a576b.json) again passes 30 of
32 registered campaigns, including the newly required original periodic edits.
The same 32 S05 followups remain stale with passing archive checks, and six
target-host inputs remain missing. All 34 tests for the incoming Q046 source
read optimization pass.

The integrated comparison gate then exposed a distinct S03 inventory error:
`udp-destination-daemon-current-a821a036` was interpreted as a generic decision
report. The archived release record retains its unchanged `d87f1a38` digest
and now has its own supplement entry. The current `561c75f8` record is separately
pinned at `c9b9823b`; the dedicated release replay already passed. All four
release supplements and 17 reference-integrity tests pass, including the new
complete-release-inventory regression. The failed integrated run is retained
by hash in the [qualification record](replay-014a576b-qualification.json).

Incoming Q040 source-bound documentation had changed without advancing its
question revision, causing the migration check to reject the merge. Q040
now advances 24 to 25 while retaining its open status and imported observations.
These corrections grant no new behavioral, structural-coverage or acceptance
credit. The corrected integrated gate remains a separate required check.

## Mixed-TTL reuse and UDP inventory correction

The [VM108 replay](../s15/vm108-cache-6e772bdb/report.json) used the
[declared schedule](../s15/vm108-cache-6e772bdb/REPLAY-PLAN.md).
All 557,056 replies matched. The candidate kept the hot entry through every
pressure cycle. Across its two runs that saved 512 upstream lookups.
Each process handled 139,264 replies on CPU 7.

| Run | Hot refetches | Elapsed seconds | Daemon CPU seconds | Peak KiB |
| --- | ---: | ---: | ---: | ---: |
| Baseline 1 | 256 | 297.63 | 12.65 | 11,844 |
| Candidate 1 | 0 | 300.58 | 14.20 | 13,484 |
| Candidate 2 | 0 | 297.07 | 12.92 | 13,384 |
| Baseline 2 | 256 | 299.26 | 13.39 | 12,044 |

The candidate used 1.08 more CPU seconds across its two runs and reached a
peak 1,440 KiB higher. Each run includes 268.8 seconds of scheduled waits.
These are descriptive observations on a shared VM. Two runs per role and
no agreed service limit leave target performance and Q042 open.

At `02db693f` the hosted reference suite reported one error in 1,872 tests.
The supplement inventory omitted the archived destination report and still
pinned the prior file at the current path. The current report and all three
archives now have separate pins. All 33 integrity and policy tests passed
locally. A [fresh native HTTPS comparison](../s05/native-doh-fin-78a77061/comparison.json)
after the inventory edit matched 84 replies across four original and eight
Rust processes. All 75 cache benchmark, HTTPS publication and freshness
tests passed. The full offline gate still requires the separate S05 checks.

## Q042 latency evidence gap

Incoming `9a90ab61` advanced Q042 to revision 25 and linked
`evidence/s15/udp-burst-a5468c69/LATENCY.md`. That path remains absent from
the committed trees at both `9a90ab61` and `51635809`; the normalized latency
follow-up publication is unavailable here. The question retains its imported
numerical observations, now explicitly unqualified pending publication and
independent review. This record supplies no measurement, comparison or target
credit. Q042 advances to revision 26 and remains open. Existing committed
README/REUSE reports and their original scopes remain unchanged.

The later incoming Q040 closure-text update is retained with Q040 revision 26,
preserving this branch's prior revision 25 correction. Q047 retains revision 10
and the completed original periodic-edit observations.

## Published hourly evidence and final source checks

The corrected integrated run at `8364bfe8` passes the S03 release-inventory fix
and the newly required S04 periodic-edit publication. Its next failure is
`pq-dnssec-mtl-forks-bc8be5d.json`: the old producer runtime differs from the
current candidate. The failed run and its first mismatch are retained. The
full registered run at that revision has 29 passes, a native FIN capture-source
refusal, stale S05 followups and unqualified target-host inputs.

Incoming `51635809` provides fresh native FIN and VM108 cohorts. After merging
those records, [all 30 selected campaigns pass at `67da2214`](replay-67da2214.json).
The missing Q042 latency document then arrives in `cf3f6868`; its six offline
rejection tests and shared-host-history replay pass. Q042 revision 27 records
the resolved publication gap while retaining the historical gap, measured
limits and pending target qualification. No performance adoption is implied.

The incoming DoH shared-cache regression in `32f5d7e3` passes a new locked,
offline MSRV execution: one passed, twenty-one filtered. Eleven DoH, twenty
VM108, seventeen PQ policy and seventeen reference-integrity tests also pass.
The [latest selected replay at `7c937733`](replay-7c937733.json) passes 29 of
30 campaigns, including S04 and native FIN. Integrated-forwarder refuses the
zero-denial export's older `crates/tdns-transport/tests/encrypted.rs` digest.
That original report/pin remains intact and needs fresh owning requalification.
Only the 29 passing campaign baselines advance to the tested commit.

Disk exhaustion interrupted the first final test/replay attempts. All 179
private/ignored files were preserved by verified atomic rename before removing
the redundant, clean task-owned checkout; no shared checkout or external
source/capture was removed. The final Rust test and campaign reports are from
the subsequent completed retry.

[Qualification](periodic-publication-7c937733-qualification.json) retains all
failed and corrected run hashes, source identities, previous baselines,
unselected campaigns and review limits. S04/Q047 acceptance, current MTL and
zero-denial requalification, remaining followups and target-host inputs remain
open. No expected result, producer identity or independent disposition was
changed to obtain these passes.

## Independent current zero-denial pair at `962e356f`

[Four fresh stock/observer daemons](../s05/integrated-denial-962e356f/README.md)
now repeat the zero-denial fixture after the DoH client-view test-source edit.
Actual retained images, compiler artifacts, build/clean logs and the observer
overlay match the original `6e772bdb` build records. All private stock packets
were audited before normalization. The captures use new process/state/namespace
instances and preserve actual build identities. Both stock trials and sixteen
observer cache publications pass; the eighteen original differences remain.

The concurrent `e306c919` primary pair is preserved. Default integrated checks
now require both current pairs, matching executable roles and disjoint PIDs.
The primary 162-process scope and supplemental four-process scope are reported
separately. Six new tests and the current integrated verifier pass, including
134 existing forwarding tests recorded by the retained primary build. Raw
traces remain private. Q027 advances to revision 57 and stays open.

[Qualification](integrated-denial-962e356f-qualification.json) binds the retained
physical-build audit, actual commands, normalized reports and failed/corrected
run hashes. This closes the test-source requalification failure without a
source waiver, altered expectations, new approval or new coverage claim.

### DNSCrypt runtime change reopens qualification

Production commit `97b09ef5` adds logical DNSCrypt certificate/shared-key/nonce
payload ownership and an explicitly component-scoped socket count. Review of
the incoming change preserved its scope: inline payload counts exclude Arc
headers, allocator metadata, spare capacity and request/response buffers.
Rotation and failed/evicted reply lifetimes retain the existing crypto APIs.
All fifteen library tests pass on locked offline Rust 1.99.1, including the
new retained-cipher and reply-lifetime checks.

That source change invalidates the older whole-runtime binding, including both
denial pairs. The current integrated verifier rejects it as required. Six
supplemental and twelve integrated rejection/regression tests pass against
the explicit pre-change `a62cb377` fixture. The shared checker fixture now
contains the supplemental records; no current source check was relaxed.
Q027 advances to revision 58 and remains open. Incoming Q046 changed its
behavioral record without advancing revision 26; revision 27 fixes that
bookkeeping and preserves its open status. Current daemon requalification
and independent disposition remain required.

### Bounded committed-source digest cache

The zero-denial reader now caches at most 8,192 committed blob digests, keyed
by repository root, exact commit object identity and path. Each validation still
checks commit identity, ancestry, the source path set, dirty crates and current
working-tree bytes. Missing blobs cannot match null expected digests. Moving
references, including hexadecimal branch aliases, are rejected before cache use.

The [controlled count comparison](denial-source-cache-verification.json) uses
the same 244-field report and unchanged harness for both reader versions.
Both accept the two valid historical validations and reject the altered
`Cargo.lock` expectation with the same reason. The second validation drops from
244 `git show` invocations to zero; the first still performs 244 reads. This is
only a subprocess-count result, with one sample per reader and no elapsed-time,
CPU, daemon or target-host performance claim. Seven focused cache tests and
twelve observer tests pass after the change. All eighteen supplemental and
integrated verifier tests also pass with the final reader against the pinned
pre-DNSCrypt `a62cb377` fixture. Both real stock reports, all nine
controls and both cache observers also pass archival validation. The separate
191-test shared-fixture run preceded this cache change and carries no final-cache
execution credit. Recorded source hashes remain unchanged; current runtime and
capture-source qualification still require fresh evidence.

## DNSCrypt accounting replay through `95e458ff`

The `97b09ef5` runtime and its recorded descendants supplied fresh deadline,
lifecycle, S03 transport, forwarding, cache, authority, feed, signed DNSSEC
and interoperability observations. The two independent four-daemon denial
pairs use the collector at `4e0864be`. The final native FIN repetitions use
`cfa9daa8` after the UDP supplement changed a collector input. All 84 client
replies match. Upstream DO differences remain under review.

Two cross-zone pairs had different peer traces. One additional root NS
query was visible in the second failed pair. Both attempts remain private.
A new complete two-run pair passed the unchanged comparison. The first
padding audit used superseded default-cache pins. Reconstructing both retained
runs against the refreshed cache evidence passed all 16 reply checks.

The persistence change at `7e146ed1` superseded this runtime while the ECS
matrices were running. Three new route matrices passed raw audit on the
earlier runtime. They do not qualify persistence. No VM108 measurement
started on this revision. The test fixtures identify their actual historical
trees. Current-source verification, Q042 deployment evidence, independent
review and slice acceptance remain separate.


### DNSCrypt lifecycle and persistent-cache integration

The new [Q046 DNSCrypt pair](dnscrypt-ownership-v2/README.md) captures version-2
certificate, shared-key and nonce payloads from two physical daemons. Fourteen
samples follow a held reply through certificate replacement, retained evicted-key
payload, completion, new-certificate use and shutdown. Process-owned socket
inodes attribute one TCP and one UDP listener at every running checkpoint;
both endpoints rebind after shutdown. The regression and its independent
lifecycle model were committed at `f743a539` before the current pair ran.

The first pair passed at `f743a539`. Incoming MI-039 commits `7e146ed1` and
`6336c082` then changed daemon/resolver inputs and the lockfile. Those first
artifacts remain frozen in their own folder and the current verifier refuses
them. A clean physical rebuild at merge `f61434e2` and two new namespace
executions produce the fresh pair. No runtime source check was relaxed.
The configured-route Q046 verifier independently rejects the new `Cargo.lock`;
this DNSCrypt extension does not replace that original-counter comparison.

All 57 focused reference, freshness-registry and campaign-runner tests pass,
including fourteen DNSCrypt rejection/regression tests. Five merged persistence
tests also pass with DNSCrypt enabled. The strict current verifier runs in the
new `q046-dnscrypt-ownership` campaign and DNSCrypt CI job. The original DNSCrypt
counterpart and pre-payload schedule reproduction gaps remain explicit. Q046
advances to revision 28; full residency, other transports, MC/DC, independent
review and S01 acceptance remain open. See [qualification](dnscrypt-ownership-v2-qualification.json).


The [clean selected replay at `bd557395`](replay-dnscrypt-ownership-bd557395.json)
passes `q046-dnscrypt-ownership`; its freshness baseline now records that tested
revision. The evidence-only merge first exposed two native FIN registry failures:
both new cohorts referenced `evidence/s05/denial-corpus-97b09ef5/build.json`
without registering it. Adding that exact dependency restores the 57-test group.
The failed run remains retained alongside the corrected run; no source-scope
exclusion or observation changed.


### Q046 after ordered multi-peer persistence

The first configured-route refresh at `c4799e07` matched all thirteen original
fields, checked twenty-five candidate-only mappings and passed all 63 candidate
controls plus the retained fourteen original controls. Both loopback-only
captures observed six actual daemon executable inodes and 42 samples each.
The old `bb7b3d53` registration remains archived unchanged.

The capture source guard now includes `persistent_cache.rs`, and the project
recipe requires offline Cargo execution. A broader test run exposed historical
profile fixtures following changed source/recipe files, plus one nonexistent
module in the command. Corrected fixtures use the actual reviewed `dab34453`
context; no legacy projection, digest pin or exception was widened. A regression
ensures the modern recipe cannot activate the old cap equivalences.

Incoming ordered persistence in `04141201` then changed the implementation
module while its resolver entry-point edit changed only documentation. The new
guard correctly rejected the `c4799e07` pair at that module; a diagnostic with
the old omitted-input list would have missed it. That diagnostic grants no
qualification credit. A new physical default build and two new namespace runs
at merge `d032896c` restore the current pair. The existing stable lifecycle
projection agrees across all four captures, excluding source and image identity
and retaining the comparator's existing treatment of process totals/timing.

The DNSCrypt whole-runtime binding was also reopened. Its `f61434e2` JSON
artifacts remain archived unchanged. A clean daemon-package rebuild and two
fresh namespace runs restore the DNSCrypt pair on `d032896c`. The final group
passes 132 reference/source/registry/runner tests and thirteen persistence and
forwarding-reload tests with DNSCrypt enabled. An audit reread all ten retained
executables from the five capture pairs and matched every actual build hash.
Both strict current verifiers pass; Q046 advances to revision 29 and stays open
for the remaining ownership scopes, structural coverage and independent review.


The [clean selected DNSCrypt replay at `ae483ca8`](replay-q046-ordered-ae483ca8.json) passes. Its
freshness baseline records that tested revision. The configured-route verifier
also passes on the same clean commit. These scoped results do not advance other
campaigns, original counterpart claims, coverage decisions or slice acceptance.


The evidence-only `1a0f6f89` update supplied another pair at `988875aa` and
changed Q046's record without advancing revision 28. The incoming pair is
preserved unchanged and its original-field comparison passes. The current
source guard rejects its older capture recipe; the registered `d032896c` pair
uses the current offline recipe. Reconciliation retains the historical reviewed
threshold fingerprint and adopts no new source exception. Q046 advances to
revision 30, preserving all pending review and coverage obligations.

Shared disk exhaustion interrupted the first incoming archive replay and recipe
check before a verdict could be produced. Only obsolete library cache files in
this task's target directory were reclaimed; executable images and captures
remain intact. Both interrupted logs and retry outcomes are retained separately.

## Recovery on `b142287c`

The unsigned AAAA persistence test originally passed an array reference to a
reader and asserted the wrong default byte limit. The repair exercises an
explicit 17-entry, 65,536-byte configuration. The default and DNSCrypt
daemon suites passed 32 and 35 tests. The change to `main.rs` reopened
runtime evidence, including both native waiter matrices.

[Verify 52667144832](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52667144832)
found a stale additional waiter matrix and a counter mutation that zeroed
an already idle block. The two 26-process matrices now have distinct
producers and process IDs. The regression selects the active block for each
resolver mode, checks its physical record and requires the verifier to reject
the missing counts. The [S03 inventory](../s03/current-refresh-b142287c/summary.json)
has 3,685 compiled occurrences. Both quiescence records remain distinct.
The [hosted DNSCrypt capture and replay](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52667144981)
reproduced the operands and outcomes at all 75 recorded sites.

The rebuilt [integrated forwarder](../s05/integrated-forwarder-b142287c/build.json)
passed 134 release tests. The [supplemental denial runs](../s05/integrated-denial-dde3bd9d/manifest.json)
used four more processes. The individual checks passed for all nine Q040
schedules, both 96-trial handoff orders, 32 deadline processes, 13 cache-state
suites, eight admission runs and both DoH FIN schedules. An initial signed
reference build included a different outer Git revision. A fresh capture
from the pinned checkout matched the independently built shape driver.

The route matrices and VM108 timing have separate gates. Q042 still needs
the deployment workload, generator and service limits. Independent review,
MC/DC acceptance and the original DNSCrypt counterpart remain open.

The 166 focused offline tests passed with the refreshed fixture at
`d9019611`. The current-source checks remain enabled for submitted evidence.

### Policy, connection recovery and cache pressure

[Verify 52672002845](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52672002845)
passed the runtime, DNSCrypt, packaging and offline reference jobs. Replay
stopped at the S03 release harness. New release, UDP receive and listener TLS
runs supplied 8, 12 and 20 observations respectively. Replay then rejected
the earlier S04 lockfile. The [four new policy suites](../s04/policy-b142287c)
matched all 32 cases, reproduced 13 candidate pairs and rejected 22 controls.
The previous measurements remain pinned. Review and coverage credit are open.

After the policy verifier changed, four original processes completed before
eight Rust processes in the [native DoH FIN replay](../s05/native-doh-fin-040f5988/comparison.json).
All 84 client replies matched. The upstream DNSSEC OK difference remains
visible. The shared checkout passed 275 offline tests at `08ce33b9`. A further
75 tests passed after adding the latest FIN observations at `1da362c5`.

The first two cross-zone capture pairs disagreed about the timing of the
PowerDNS root NS refresh. Request-specific work and replies agreed in all
six 60-request runs. The collector now records the recursor's background
refresh separately and waits up to five seconds for it after the last query.
Both [first](../s05/pq-dnssec-cross-zone-b142287-a.json) and
[second](../s05/pq-dnssec-cross-zone-b142287-b.json) observations recorded
exactly one refresh. The checks still compare the work for every query.

The [VM108 cache trial](../s15/vm108-cache-b142287c/report.json) followed
the frozen baseline, candidate, candidate, baseline order. All 557,056
replies matched. The candidate avoided all 512 hot-name refetches across
its two runs. Combined daemon CPU time rose from 21.96 to 24.03 seconds
and the highest measured peak rose from 12,032 to 13,556 KiB. These
shared-host measurements describe a tradeoff. No service limits or comparison
margin were set. They do not qualify Q042.

The first four ECS schedules passed raw audit across 3,648 Rust trials.
The full set still requires fresh observations and current-source replay.

### DNSSEC flags and stale-referral recovery

The [DNSSEC comparison](../s05/do-signature/README.md#does-the-upstream-do-difference-indicate-a-failure)
separates upstream DO, client-requested signatures and the AD claim.
All 25 focused resolver tests passed on the retained MSRV test executable
from `b142287c`. With either client order, one DO-set upstream request
served both clients. Only the DO-set client received the supplied signature.
AD stayed clear with validation off. The signed route and plain retry checks
verified 84 and 12 processes respectively. Signed DoQ, DNSCrypt and
independent review remain open.

A [clean selected replay](replay-before-ecs-33035ab3.json) passed 31 checks
on `33035ab3`. Q042 remained unqualified and the ECS follow-ups were outside
that selection. The broader CI replay found stale resolver source in the
referral-cache reports. The [first recovery run](../s05/resolver-stale-referral-recovery-b573029.json)
and [second recovery run](../s05/resolver-stale-referral-recovery-9aa0d62.json)
used separately built stock and observer pairs. Across both captures,
16 processes covered the stale reads and recovery after either deadline
expired first. The prior client results and reference differences reproduced.
All 51 focused DNSSEC, FIN, plain retry and referral tests passed.

### ECS and offline replay at `479c868a`

[Verify 52680390989](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52680390989)
stopped at the first of four incorrect referral checksums. The verifier
expects the digest of each group, including repository-relative filenames.
The corrected pins passed the full comparison replay on `6bd3f734`.
All 1,942 offline tests passed there with one shared checkout for current
route, cache and transport fixtures. Interrupted test checkouts now release
their Git registrations.

The 15 ECS schedules used `b142287c` for both builds. Each build ran 4,704
trials and recorded 32,448 client replies. The observer also recorded 32,736
cache snapshots. The [overlap replay](../s05/overlap-views/README.md)
required a new conditional observer run because three process IDs coincided
with frozen original controls. All 43 S05 follow-up checks passed after the
repeat. The original reports and previous Rust digests remain pinned.

Removing the build checkout's UDP source exposed a dependency on its absolute
path in the [S03 release replay](../../qualification/s03_udp_destination_current_release.py).
Restoring the source reproduced the recorded exports. With the source absent
again, selecting the embedded filename in one LLVM export per profile
reproduced all four branch maps and export digests. All 47 focused tests
passed. These observations confer no MC/DC or independent review credit.

The [clean snapshot](replay-479c868a.json) passed 32 of 33 campaigns.
[Q042 deployment qualification](../performance/q042-qualification-plan.json)
remains unqualified with six missing inputs. Its baseline stays in place.
The S05 follow-up check covers this checkpoint. The separate
[baseline update](#baseline-update-at-d5534219) records the completed retry.

## Private-route and verifier reconciliation at `9aad8c5d`

The current private ECS route packages at
[`e9f2c737`](../s05/cache-signed-e9f2c737/README.md) replace the stale
`c76eb208` route cohort for current qualification. Standard, TCP and additional
route matrices contribute 720 distinct process IDs. The source-bound current
S05 aggregate now checks 1,016 distinct daemon IDs across cache/UDP, signed ECS,
authority, denial and private-route evidence. The `c76eb208` package remains
pinned as an archive.

The iterative verifier now validates runtime freshness before the new
admission-build schema. Current signed UDP and iterative schedules were then
replayed in fresh user/network namespaces with loopback only. The signed UDP
package contains eight process IDs; the iterative package contains 48 and
binds a separately cleaned DNSCrypt-enabled admission build. Both packages
pass their current-source verifiers. The aggregate now checks 1,016 distinct
daemon IDs. Older `c76eb208` files remain archive inputs only.
