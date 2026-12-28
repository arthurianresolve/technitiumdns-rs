# Earlier migration checks by build

These records preserve the comparisons, failed attempts, build identities and
follow-up instructions from the [plan at `c0705fba`](https://github.com/arthurianresolve/technitiumdns-rs/tree/c0705fbae0ef175051bf6c3e2c89d8d52f1c840e/technitiumdns-rs).
References to the current candidate within an entry apply to that entry's build.
Consult the [evidence index](README.md) for later replays and the
[slice gates](../technitiumdns-rs/Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates)
for acceptance.

## Q027 source check

During the documentation review on 28 December 2026,
`python3 -B tools/reference/verify_evidence.py --comparisons-only` stopped at
`S05-STALE-002`. The [registered pair](https://github.com/arthurianresolve/technitiumdns-rs/blob/c0705fbae0ef175051bf6c3e2c89d8d52f1c840e/tools/reference/verify_evidence.py#L2336-L2340)
from `a60e9b9` failed the source check for `crates/tdns-resolver/src/pool.rs`.
The focused command reproduced the same error at `a069229a`, whose Rust
sources match `c0705fba`.

```sh
python3 -B tools/reference/replay_native_stale_referral.py --compare \
  evidence/s05/resolver-stale-referral-daemon-current-a60e9b9-a.json \
  evidence/s05/resolver-stale-referral-daemon-current-a60e9b9-b.json
```

The failure established stale provenance. The [original comparison](s05/RESOLVER-STALE-REFERRAL.md)
and the `a60e9b9` pair remain historical. The [updated verifier](../tools/reference/verify_evidence.py)
checked two fresh daemon runs at `5cc9549`, the [cache observations](s05/resolver-stale-referral-cache-5cc9549.json)
and [both recovery orders](s05/resolver-stale-referral-recovery-5cc9549.json).
The focused command above passes with `5cc9549` in both filenames.
Review of the response difference remains open.

## Resolver and authority comparisons

The [recorded verification at `ba9cdf55`](README.md#earlier-verification-results) passed through S07 transfer checks. Subsequent source changes require [campaign requalification](../technitiumdns-rs/Technitium-Material-Improvements.md#campaign-freshness). The [checkpoint](material-improvements/REQUALIFICATION-CHECKPOINT.md) records the integrated verifier stopping at the earlier forwarder capture. The [S05 queue](s05/COMPATIBILITY-ADJUDICATION.md) tracks independent decisions separately. S05 and S06 remain open.

**Forwarding and cache.** The [earlier integrated replay](s05/integrated-forwarder-a7330b6f/README.md) retained 32 signature differences per signed run. The [nine companion campaigns](s05/RESOLVER-REPLAY-1024c3eb.md) matched all 32 caller-deadline and 56 retry-deadline reply pairs. The upstream DO flag differed in ten and 18 profiles respectively. Review those differences separately.

**Previous comparisons.** The [nine resolver and authority replays](s05/RESOLVER-REPLAY-4fc0c7d8.md) repeated the [accounting schedules](s05/ACCOUNTING-REFRESH.md). Both worker deadline schedules matched all paired client bytes. The upstream DNSSEC OK bit differed ten times with the 6,000 ms worker and eighteen times with the 4,000 ms worker. The [separate captures at `f698fba4` and `a3b4dec1`](material-improvements/README.md#combined-candidate-at-f698fba4) also retained their own build identities. Keep the [earlier timing overruns](s05/ACCOUNTING-REFRESH.md#collection-limits) and the concurrent CNAME result visible for review.

<details>
<summary>Earlier forwarder, resolver and authority results by build</summary>

**Integrated forwarder.** The [build record](s05/integrated-forwarder-9a58c9bb/build.json) binds the `65210f39` runtime, `9a58c9bb` UDP and encrypted ECS captures, and `eb62ec7f` signed authority replay. The daemon sources match across all three. The validation peer has a separate lockfile. Two runs each reproduced 109 ordered results with 47 local authority controls and 32 pending signature differences. Six signed DoT and DoH/2 profiles produced 512 replies and 256 observed cache selections. Sixteen TTL-zero denial publications preserved disjoint entries and removed covering entries. These results leave compatibility and independent review open.

At `cfcae463` the nine checks and the separate [explicit-forwarder replay](s05/ETCHDNS-FORWARDING.md#release-replay-at-056dcffc) passed before the former integrated check stopped at `68700e9a`. The [adjudication record](s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness) and [stock build correction](s05/STOCK-BUILD-ISOLATION.md) identify the producers and rebuilt executables.

**Nine checks before the accounting replay**

| Check and producer | Verified observations | Remaining limits |
|---|---|---|
| [Native library lifecycle](s05/native-waiter-lifecycle-client-admission-refresh/README.md) `1c88bd37` | 26 processes and 2,128 snapshots cover waiter limits 1, 2, 4 and 512, cancellation, independent deadlines and cache publication. | Library cancellation does not establish socket disconnect behaviour or encrypted-listener capacity. |
| [Paired caller deadlines](s05/waiter-deadlines-admission-refresh/README.md) `9dc5d471` | 32 processes and 104 reply records cover four UDP/TCP caller pairings. A surviving caller and a warm read succeeded after the first timeout. | The worker budget was 6,000 ms. |
| [Default-worker retries](s05/waiter-retry-deadlines-admission-refresh/README.md) `8f9330b9`, build `9dc5d471` | 56 processes and 176 replies cover both late-EDNS orders with a 4,000 ms worker and 2,000 ms callers. All 56 paired reply hashes matched. | Other cancellation schedules and representative load remain open. |
| [DoQ views](s05/doq-views-admission-refresh/README.md) `8f9330b9`, build `9dc5d471` | Eight daemons matched 56 original replies. Each run used five connections by default or two with reuse, one per view. | Review capacity, draining and cancellation separately. |
| [Cache maintenance](s05/cache-maintenance-admission-refresh/README.md) `8f9330b9`, daemon `9dc5d471`, library `1c88bd37` | Two daemons matched eight pressure replies and two local answers. Six library processes checked expiry, byte pressure and FIFO fallback. | Only the library tests inspect internal eviction decisions. |
| [Native routing and referrals](s06/native-integration-admission-refresh/README.md) `8f9330b9`, build `9dc5d471` | 38 daemons produced 450 client observations. Each routing run included 80 cold/warm pairs. | Review six stricter forwarding refusals and two unbound child referrals separately. |
| [Legacy forwarding index](s05/forwarding-index-current/README.md) `b34d9a0c`, verified at `decd26ab` | The index and prior scan matched 480 original selector observations per pass and 769 exchanges per daemon run, including peers, views and warm work. | Physical traffic used UDP with validation off. Mixed descriptors do not exercise TLS or validation. Reload and load tests remain open. |
| [Native cache admission](s05/admission-cache-current/README.md) `939b4683`, builds `6733d6ad` | Eight daemons produced 48 client replies and 24 direct snapshots for covering and unrelated SOAs and valid and malformed EDEs. | Preserve the recorded differences. Repeat during stale refresh and on additional routes. |
| [Native cache state](s05/cache-state-current/README.md) `3c390ff5`, stock build `6733d6ad` | 13 schedules, 52 isolated trials, 72 daemons and 108 snapshots cover ECS and view selection, alias denials, UDP/TCP fallback and stale replacement. | Source-port reuse and signed authority integration have separate evidence. |

**Explicit forwarder.** The [S05-A replay](s05/ETCHDNS-FORWARDING.md#integrated-replay-after-s05-a) repeated the `056dcffc` eviction and retry schedules twice and passed 56 forwarding tests. Each run used four alternating FIFO/SIEVE pairs and two seven-step backoff schedules. SIEVE avoided all 736 repeat hot-name queries under pressure. Backoff avoided one repeat send to the failed peer.

The [pinned original](s05/original-waiter-lifecycle/README.md) admitted all 513 callers in the largest trial. Capacity beyond that remains unknown. The [earlier cache and authority trials](s05/cache-state/README.md) observed UDP source-port reuse, reconstructed the malformed-packet regression and exercised a working local zone in 47 daemons per signed run. The [explicit-peer diagnostic](s05/RESOLVER-MULTI-EDE-BOUND.md#direct-explicit-peer-cache-state) covers oversized SERVFAIL.

</details>

The [S05 improvement ledger](s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-a-controls) reports 129 passing resolver library tests, including six background-work and TTL regressions, and two daemon snapshot tests. Repeat [Q025–Q027](../technitiumdns-rs/Technitium-Rust-DNS-Checks.md#q025--admission-under-load) with the new controls. Original comparisons, load tests, compiled decision coverage and independent review remain open.

<details>
<summary>Earlier replays by runtime change</summary>

| Runtime | Library lifecycle | Paired deadlines | Default-worker retry |
|---|---|---|---|
| First captures | [Waiter limits](s05/native-waiter-lifecycle/README.md) | [Surviving caller](s05/waiter-deadlines/README.md) | [Late EDNS](s05/waiter-retry-deadlines/README.md) |
| Transport counters | [Library](s05/native-waiter-lifecycle-counter-refresh/README.md) | [Daemon](s05/waiter-deadlines-counter-refresh/README.md) | First capture above |
| Explicit pools | [Library](s05/native-waiter-lifecycle-pool-refresh/README.md) | [Daemon](s05/waiter-deadlines-pool-refresh/README.md) | [Retry](s05/waiter-retry-deadlines-pool-refresh/README.md) |
| Encrypted routes | [Library](s05/native-waiter-lifecycle-encrypted-refresh/README.md) | [Daemon](s05/waiter-deadlines-encrypted-refresh/README.md) | [Retry](s05/waiter-retry-deadlines-encrypted-refresh/README.md) |

The earlier [DoQ view](s05/doq-views-lifecycle/README.md), [cache maintenance](s05/cache-maintenance-lifecycle/README.md) and [routing and referral](s06/native-integration-lifecycle/README.md) reports predate shared client admission. Use their captured builds for reproduction.

</details>

At `68700e9` the [DoQ and native cache comparison](s05/DOQ-REUSE-AND-CACHE-PRESSURE.md)
covered S03 stream lifetime, S05 forwarding and admission, and S06 local authority under pressure.
[Release trials](s03/DOQ-CACHE-RELEASE.md) covered peer refusal and recovery.
The [S15 loopback profile](s15/DOQ-CACHE-PROFILE.md) and [loss and pressure trials](s15/doq-cache-qualification/README.md)
record costs on the test host. Target qualification, release decision coverage and integrated acceptance remain open.

The same daemon repeated [admission](s05/resolver-admission-cache-68700e9.json),
[unsigned TTL-zero denials](s05/RESOLVER-STALE-ZERO-DENIAL.md#integrated-replay-at-68700e9),
[signed ECS](../technitiumdns-rs/Technitium-Rust-DNS-Checks.md#q043--ecs-cache-scope-selection),
[minimized NS negatives](../technitiumdns-rs/Technitium-Rust-DNS-Checks.md#s05-minimized-ns-negative-results)
and [DNSSEC interoperability](../technitiumdns-rs/Technitium-Rust-PQ-DNSSEC.md#current-status).
At `b270ae2`, [stale recovery](s05/resolver-stale-referral-recovery-b270ae2.json)
cleared retry on replacement in both deadline orders.

The [DO and signature comparison](s05/do-signature/README.md) recorded
the original iterative response DO bit. Two signed-negative replays also ran
with local authority. When the original kept global validation on and the
conditional DoT or DoH/2 target had validation off, both servers returned DO=1.
Technitium returned only the A record. Rust also returned its RRSIG. With both
validation settings on, an insecure delegation took seven cold peer requests
in Technitium and eight in Rust.

In the [sequential plain-retry comparison](s05/plain-retry-cache/README.md),
both servers reused the unsigned answer for DO=0. For DO=1, Technitium cleared
response DO and reused the answer. Rust preserved DO and repeated the EDNS
attempt and plain retry because the cached entry lacked signature capability.
These differences await independent review.

The [native zero-cap lifecycle matrix](s05/native-zero-coexistence/README.md)
adds 128 stock/observer daemons with local authority. It verifies coexistence,
selection and independent expiry for unscoped and covering `/0` entries over
DoT/DoH2, both ECS families and validation modes. The matching 64-process
original comparison now records distinct source-zero answers, cold ECS
echo and nonvalidating DO/RRSIG fields. Broader Q043 gates, field-level
compatibility decisions and integrated acceptance remain open.

The [signed scoped TTL-zero denial comparison](s05/signed-zero-denial/README.md)
adds 48 original/stock/observer processes over UDP, both ECS families and
validation settings. It verifies 288 resolver replies, 48 local-authority
controls and 96 cache snapshots from each server's observer. Original TTL 30,
capped client ECS and retained expired state differ from Rust TTL 0, caller
ECS and broad-scope removal. Both preserve the live sibling and refetch the
covered answer. Signature visibility, peer work and compatibility decisions
remain separately pending review; other Q043 routes and views remain open.

The [encrypted denial extension](s05/encrypted-zero-denial/README.md)
adds 288 original/stock/observer processes on default, conditional and named
DoT/DoH2 routes. It records 1,728 workload replies, 288 local-authority controls,
192 live route controls, 576 original direct-state observations and 672 native
snapshots. Rust removed the overlapping entry and returned a denial with TTL zero.
Technitium returned TTL 30 and retained expired broad and negative records.
Both refetched the covered answer and served the disjoint answer from cache.
Original global validation follows the selected target here; the older
conditional captures with global validation still enabled retain their own
DO observation. Other Q043 combinations and compatibility review remain open.

<details>
<summary>Earlier resolver fixes, comparisons and replay limits by revision</summary>

The [integrated daemon at `f81a7e3`](s05/ETCHDNS-FORWARDING.md#reproduction-and-review) includes the Linux wildcard UDP listener, the Advanced Forwarding index and the explicit-peer changes. The [replay peer lockfile](../tools/resolver-spike/Cargo.lock) changed at `726bd27`. Between those two earlier revisions the daemon sources and workspace lockfile stayed the same. The [offline verifier](../tools/reference/verify_evidence.py) checks those inputs against the recorded runs.

The earlier daemon repeated admission, recovery, signed ECS and the BIND, PowerDNS and MTL comparisons. With the updated peer, 360 minimized NS replies matched across two runs. The 42-workload algorithm and 55-scenario policy suites each passed twice.

The [wildcard listener](s03/WILDCARD-UDP.md) and [forwarding index](s05/FORWARDING-INDEX.md) changed the runtime at `e244d3d`. The [workspace run](s15/WARM-CACHE-PEER.md) and [DNSCrypt refresh](dnscrypt/SOURCE-REFRESH-OXIDNS.md) cover that candidate. The earlier [minimized NS correction and companion runs at `a3d859a`](s05/RESOLVER-MINIMIZED-NXDOMAIN.md#refreshed-evidence) retain their original scope.

Runtime `72ac421` deduplicates signed ladders in outgoing algorithm-19 proofs. The [live fork rerun](s05/PQ-DNSSEC-MTL-CANDIDATE.md#response-local-ladder-deduplication) includes direct and downstream validation, truncated UDP and standalone TCP answers. The [five-phase ZSK replay](s05/PQ-DNSSEC-MTL-CANDIDATE.md#live-zsk-rollover) covers a fixed KSK and DS. The [parent DS transition](s05/PQ-DNSSEC-MTL-CANDIDATE.md#parent-ds-changes-with-a-warm-resolver) covers a mismatch and repair on the same live resolver. A six-publication replay covers child KSK overlap, retirement and repair.

For the earlier runtime `023c40b`, evidence commit `be50632` records
paired Rust runs of the 42-workload algorithm and 55-scenario advertised-PQ
policy suites, signed DoH ECS for both client address families and stale cache
recovery. The Rust suite counts and results apply to the individual recorded
runs. [Evidence commit](https://github.com/arthurianresolve/technitiumdns-rs/commit/be506324731ca0407314f2a42dbf6f9fdbffe3a8)

The [original Q027 review](s05/EXIT.md#q027-stale-service) and
[signed stale rerun](s05/SIGNED-STALE-RERUN-870DCBA.md) record
the earlier recovery schedules. The [stock and instrumented daemon replay at `37ae958`](s05/Q027-OBSERVERS-37AE958.md)
matched the pinned C# failure schedule's two-second lifetime and peer work.
It observed expired-entry removal, caller-key failure backoff and fresh
recovery. The stale-referral observer measured active retry, then confirmed
replacement cleared it under both deadline orders. The DO difference in
the failure schedule and independent deviation review remain open.
The [observer and S06 replay at `4d00381`](s05/Q027-S06-REPLAY-4D00381.md)
confirmed expired-entry removal and retry clearance under both deadline
orders. The offline checks now reject noninteger deadline intervals and
type substitutions in reply and cache-entry fields.
The [`380dab5` referral replay](s05/RESOLVER-STALE-REFERRAL.md#current-source-bound-rerun-at-380dab5)
and [`e61150d` cache observer](s05/resolver-stale-referral-cache-e61150d.json)
record the stale A and active retry after the incomplete referral.
At `aed7181`, the [stock and instrumented stale-referral
observer](s05/resolver-stale-referral-cache-aed7181.json) repeated
the retained stale A and active retry state, then confirmed fresh replacement
and retry clearance under both deadline orders. The original empty-NOERROR
result still differs, and independent Q027 review remains open.

For Q043, `32ebddc` crossed IPv4 and IPv6 upstream DoH sockets with /24 and
/56 client ECS caps. The pinned server and Rust retained their observed
DNSSEC and cache behavior in all 192 stock replies. An instrumented Rust
build matched the stock replies and identified the entries returned by 96
lookups. The client-to-resolver leg used IPv4. A separate [BIND algorithm-18 replay](s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#algorithm-18-with-ecs-and-two-policy-views) exercised both ECS families over IPv6 DoT and DoH with two policy views on one daemon. The [BIND cache observer](s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#cache-entries-selected-by-the-two-views) identified 192 route-local entries across the same two views, including the strict diagnostic and ordinary authenticated answer. The subsequent [signed DoT overlap and expiry replay](s05/RESOLVER-DOT-ECS-CANDIDATE.md#signed-overlapping-scopes-across-two-views) selected the narrow scope in both insertion orders and switched to the broad scope when it expired. The [encrypted follow-up](s05/RESOLVER-DOT-ECS-CANDIDATE.md#signed-doh-overlap-and-exact-source-fallback) reproduced overlap and expiry over DoH and checked exact-source reuse and covering precedence over DoT and DoH. The [pinned signed scope comparison](s05/RESOLVER-DOT-ECS-CANDIDATE.md#pinned-technitium-signed-scope-comparison) measured 208 replies and cache snapshots. It reproduced broader-scope selection and shorter exact-source reuse by the original. Independent deviation review remains open. The [algorithm-19 MTL-NSD replay](s05/PQ-DNSSEC-MTL-CANDIDATE.md#native-dot-with-a-signed-parent-and-ecs) measured valid, altered-leaf and mismatched-DS outcomes for both ECS families over native DoT. A subsequent parent DS mismatch and repair exercised both ECS families across answer and failure expiry. Independent deviation review remains open.
[Signed DoH family matrix](s05/RESOLVER-DOT-ECS-CANDIDATE.md#signed-ecs-across-upstream-address-families)

For Q044, the isolated named-anchor and trusted enclosing-parent controls
passed. The 42-workload algorithm suite retained its prior typed outcomes. The 55-scenario policy suite retained its client and warm-cache outcomes with fewer cold peer requests. [DS signal reuse](s05/PQ-DNSSEC-DS-SIGNAL-999407E.md) The [PowerDNS Authoritative comparison](s05/PQ-DNSSEC-POWERDNS-AUTHORITY.md) covers online signing and presigned zones in 18 independent trials. The [PowerDNS Recursor comparison](s05/PQ-DNSSEC-POWERDNS-RECURSOR.md) reproduced the earlier Rust SERVFAIL on a signed CNAME to an absent target. At `244aff0`, Recursor and Rust authenticated NSEC and NSEC3 terminal denials. Cross-zone transitions, algorithm-18 rollover and independent policy review remain open. Integrated S05/S06 acceptance remains open across these cases.
[Algorithm suite](s05/pq-dnssec-algorithms-380dab5.json)
· [Policy suite](s05/pq-dnssec-policy-380dab5.json)
· [Named-anchor checks](s05/PQ-DNSSEC-POLICY-CANDIDATE.md#isolated-named-trust-anchors)

The earlier `cd5aa23` refresh records the 55 policy scenarios, TTL-zero denial
and timeout-fallback pairs, and the disposable late-plain observer at that
source. The verifier now includes vendored runtime patches and build settings.
[Historical policy runs](s05/PQ-DNSSEC-POLICY-CANDIDATE.md#hybrid-dot-and-ecs-policy-replay)

The [native TLS and S05 source refresh at `1dae11e`](s05/NATIVE-TLS-AND-S05-REFRESH-1DAE11E.md) records 19 native replay pairs, signed-negative and iterative ECS pairs, two zero-denial/cache observation runs, signed ECS, and two algorithm-14–19 daemon runs. At that historical checkpoint, the global evidence verifier passed 226 comparator tests and 63 pending register/adjudication rows. This refresh adds no acceptance or independent approvals.

The [source-bound zero-denial pair at `e2b7d5e`](s05/resolver-ecs-zero-denial-native-current-e2b7d5e/comparison.json) passed twice with the same typed client and peer outcomes as the [historical `63f278f` pair](s05/resolver-ecs-zero-denial-native-current-63f278f/comparison.json). These clean-daemon replays do not observe internal cache state. The separate [publication observations at `fc8a9ac`](s05/resolver-ecs-zero-denial-native-current-fc8a9ac/cache.json) remain historical evidence for two unsigned native UDP schedules; they do not establish state on the newer executable. Independent deviation decisions, current cache-state observations and integrated S05/S06 acceptance remain open. Raw export files stay outside Git under the [capture procedure](../tools/reference/README.md#q027-ttl-zero-ecs-denial-replay).

The [broader integration rerun at `ab72674`](s05/INTEGRATION-2026-12-19-AB72674.md) recorded passing workspace checks, route and authority replays, child binding, two independent 33-case DNSSEC matrix runs, and paired signed-negative and iterative unsolicited-ECS checks. The [earlier failed matrix at `8e0773d`](s05/INTEGRATION-2026-12-18-8E0773D.md) remains historical evidence.

The [20 December DNSSEC matrix rerun at `488f419`](s05/INTEGRATION-2026-12-20-488F419.md) passed twice in isolated namespaces. Each run covered 33 paired daemon comparisons, 40 signed-stale phase observations and four extended validation cases against frozen reference data. This later evidence covers that matrix at its recorded source. The [22 December rerun at `f8589e4`](s05/INTEGRATION-2026-12-22-F8589E4.md) repeated the same matrix twice with byte-identical logs. Q027 differences and full S05 acceptance remain open.

The [historical Q044 route probe `1535783`](s05/PQ-DNSSEC-INTEGRATED-14-19.md) predates ML-DSA support. The [26-workload replay at `fc8a9ac`](s05/PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md) remains historical evidence for DNSKEY/leaf expiry, signed denial and the shared DNSKEY RRset correction. The [32-workload dual-chain replay at `63f278f`](s05/PQ-DNSSEC-DUAL-CHAIN-63F278F.md) passed twice after the reply-admission correction. It adds six mixed classical/PQ and PQ-only DS workloads without establishing an explicit require-PQ policy. A KSK-anchored BIND-to-Rust [resolver route](s05/PQ-DNSSEC-BIND-RESOLVER-CANDIDATE.md) passes with AD and UDP-to-TCP retry. A [signed parent-DS adapter test](s05/PQ-DNSSEC-BIND-DS-CHAIN-CANDIDATE.md) and [seven-scenario live parent-DS daemon route](s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md) pass. The latter observes ordinary any-valid A signature behavior even with only a PQ parent DS. Later trials below cover algorithm-18 rollover and cross-zone aliases.

The [historical Q044 rerun at `66f2fb9`](s05/PQ-DNSSEC-32-WORKLOAD-66F2FB9.md) passed 32 DNSSEC algorithm workloads twice in isolated daemon processes. Its typed results equal the earlier dual-chain candidate. This refresh does not close Q044 interoperability, policy or integrated acceptance gates.

The historical [source refresh at `fc8a9ac`](s05/PQ-DNSSEC-AND-S05-REFRESH-FC8A9AC.md) repeated the earlier native, signed-negative, iterative ECS and cache-publication checks. At that checkpoint, the verifier passed 226 comparator tests and 64 pending register/adjudication rows. The [historical `63f278f` record](s05/PQ-DNSSEC-DUAL-CHAIN-63F278F.md) repeated 19 native replay pairs, signed-negative and iterative ECS pairs, and clean zero-denial observations after the reply-admission correction. Existing typed outcomes were unchanged. Those runs remain evidence for their recorded sources; they do not supply the broader integrated rerun after the later shared-pool corrections, refresh the historical cache instrumentation or approve deviations.

At `380dab5`, the [source-bound algorithm-14–19 record](s05/pq-dnssec-algorithms-380dab5.json) and [advertised-PQ policy record](s05/pq-dnssec-policy-380dab5.json) passed twice in isolated loopback-only process runs with byte-identical typed summaries. The [Local replay report](s05/S05-SOURCE-REFRESH-380DAB5.md) records both builds and links the earlier `738fbd1` CI results. The 42-workload and 55-scenario typed outcomes match those runs; That replay covered the algorithm and policy suites. Later BIND runs covered rollover.

The [BIND algorithm-18 KSK rollover](s05/PQ-DNSSEC-BIND-KSK-CB3C5CC.md) at `cb3c5cc` exercised a persistent native TCP daemon with advertised-PQ validation. Two isolated runs verified dual DS, cutover, retired-signature rejection, cached failure and recovery. The [encrypted follow-up](s05/PQ-DNSSEC-BIND-KSK-ENCRYPTED-5FE8C5F.md) at `5fe8c5f` verified A, authenticated NXDOMAIN and NODATA through the same rollover over hybrid DoT and HTTP/2 DoH. The [NSEC3 replay](s05/PQ-DNSSEC-BIND-KSK-NSEC3-0EAD5A3.md) repeated the same rollover over both transports. The [PowerDNS cross-zone comparison](s05/PQ-DNSSEC-CROSS-ZONE-0EAD5A3.md) matched 120 typed replies across classical, PQ and unsigned zones. Two more isolated runs at `c1de0ef` matched 120 typed replies. The [mixed-view rollover](s05/PQ-DNSSEC-BIND-KSK-VIEWS-921E83B.md) at `921e83b` confirmed separate cold upstream requests and warm reuse in ordinary and strict views on the same daemon. Rollover with divergent policy verdicts, Q040 peer work and independent review remain open.

The [DNSKEY reuse and source-bound S05 replay](s05/S05-DNSKEY-REUSE-48BBEC4.md) repeats the mixed-view BIND schedule after response-local DNSKEY reuse. It records unchanged typed replies and reduced peer requests on authenticated denials. The [algorithm suite](s05/pq-dnssec-algorithms-48bbec4.json), [advertised-PQ policy suite](s05/pq-dnssec-policy-48bbec4.json) and stale-referral stock and observer pair were repeated at `48bbec4`.

The [S05 cache review](s05/FAILURE-CACHE-REVIEW.md#late-plain-retry-after-a-complete-answer) records the `35982ed` late plain-retry cache correction, an `e2b7d5e` full-daemon race regression and historical source-bound timeout-fallback and TTL-zero denial pairs. The [paired pinned-original concurrent capture](s05/resolver-timeout-fallback-concurrent-reference.json) observed one shared lookup for DO=0 and DO=1 callers, no second peer request, and the plain A32 on both cold and warm reads. The Rust daemon race regression passed after a pre-fix failure. A [disposable instrumented daemon pair at `c362780`](s05/resolver-plain-late-cache-current-c362780.json) directly observed one fresh signature-capable cache entry after both publications in the one-slot schedule, without a plain entry. Review the split-flight peer work and DO=1 answer, broader cache schedules, MC/DC and integrated S05 acceptance independently.

The [S05 exit review](s05/EXIT.md) records the tested build, comparison rules and reviewed differences. Its acceptance covers opt-in service in the isolated Linux tests at that recorded build. The [prior implementation-source rerun at `98fff65`](s05/INTEGRATION-2026-12-18-98FFF65.md) includes the [native unsolicited-ECS response guard and bounded explicit-peer failure cache](s05/NATIVE-ECS-BOUNDARY.md#unsolicited-peer-ecs-while-native-ecs-is-disabled) and the later mixed-failure correction; local and GitHub controls passed. Paired original UDP, TCP and DoT captures and the later [mixed-peer](s05/resolver-ecs-unsolicited-multi-reference.json) and [all-invalid](s05/resolver-ecs-unsolicited-multi-all-invalid-reference.json) two-target UDP captures measured admission of the invalid scoped answer. Independent review of the intentional Rust rejection remains open. A pilot still requires integrated authority acceptance, administration, telemetry and release qualification.

The [private-source UDP comparison](s05/RESOLVER-ECS-PRIVATE.md#matched-rust-daemon-observation) records the explicit-private warm ECS and inferred TEST-NET upstream ECS differences. At `67341aa`, six process-bound publications across three schedules showed exact, unscoped entries. All 12 stock and instrumented daemon trials agreed on the client and peer outcomes. [Publication evidence](s05/RESOLVER-ECS-PRIVATE-CACHE-OBSERVATION.md#source-bound-replay-at-67341aa)

The [DoT and DoH/2 ECS comparisons](s05/RESOLVER-DOT-ECS-CANDIDATE.md) measured the upstream IPv4 /24 cap and covered warm reuse. Rust echoed the client’s /32 on the cold reply and the original returned /24. Rust set upstream DO on the nonvalidating route. The [signed HTTP/2 comparison](s05/RESOLVER-DOT-ECS-CANDIDATE.md#signed-ipv6-ecs-over-http2) also measured the IPv6 /56 cap and Rust’s /128 echo. At `72ac421` the [strict-policy replay](s05/PQ-DNSSEC-POLICY-CANDIDATE.md#isolated-named-trust-anchors) covers isolated named anchors and authenticated enclosing-parent controls. The remaining route, source, view and validation matrix, direct cache metadata for other schedules, CNAME-negative deviation reviews and independent S05/S06 acceptance remain open under their linked cases.

The [signed encrypted ECS matrix at `3db1b1a`](s05/RESOLVER-SIGNED-ECS-3DB1B1A.md) repeated 416 Rust replies and 208 pinned-original replies over DoT and DoH. It measured zero warm peer requests and verified the selected entries in both Rust policy views. The [signed encrypted zero-cap comparison](s05/RESOLVER-SIGNED-ECS-ZERO-CAP-5747C30.md) also measured cold echo, signed scope-zero reuse and the pinned original's explicit source-zero refetch on both encrypted transports. The [signed ECS matrix at `d0e5bc0`](s05/RESOLVER-SIGNED-ECS-MATRIX-6D93EFF.md#current-candidate-refresh-at-d0e5bc0) repeated 512 stock and instrumented Rust replies across overlap, exact-source and zero-cap schedules, with 256 direct cache observations. Q043 still has pinned-original differences, remaining route and validation schedules, and independent review open. The [source-bound replay at `48bbec4`](s05/S05-DNSKEY-REUSE-48BBEC4.md) also repeated Q044’s 42-workload and 55-scenario suites.

The [CD/checked route comparison at `1f91ba09`](s05/checked-ecs-routes/README.md) repeats valid and altered signatures across all 12 supported native route positions in both ECS families. It verifies 1752 workload replies from 292 original/stock/observer processes, including four matching original parent controls, with 600 original direct observations and 672 native snapshots. The unchecked/checked partitions and AD, ECS, EDE and peer-work differences are measured. Load, broader view/RRset combinations, IPv6 upstream sockets and independent decisions remain open; this adds no integrated acceptance.

</details>

## Integration and regression history

### Resolver checks at `d389ec6`

The [S05 handoff](../technitiumdns-rs/Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) tracks the later candidate. Keep the failed exchanges as regression inputs.

<details>
<summary>Failed exchanges, peer DO observations and replay requirements</summary>

[Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50437885670/job/155626856258) stopped in the loopback service replay. The observer expected an empty OPT record with DO clear. [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50437885665/job/155626856263) reported differences in the authority or OPT section, RRSIG visibility and encrypted peer flags. The [DNSCrypt evidence check](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50437885632) passed independently.

1. Reproduce the failing exchanges on isolated peers. Record client DO and CD, validation mode, route, upstream DO, response flags and RRsets. Distinguish direct child authority traffic from recursive forwarding.
2. For `S05-UPSTREAM-DO`, the [paired original capture](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50446630139/job/155655053557) measured DO clear on 73 of 73 peer queries. The [recorded Rust candidate](s05/resolver-native-route-do-candidate.json) set DO on all 73. Both had the same counts per peer. Compare the [native DO controls](../crates/tdns-resolver/src/native/do_tests.rs) and client replies separately. Correct the implementation or observer according to the observed contract. Keep intentional differences pending independent review.
3. Link the failing and corrected jobs. Repeat the daemon, signed, ECS and authority checks twice on one clean candidate. Record source, lockfile and binary digests, peer counts and remaining differences before reassessing S05/S06.

</details>

**S05/S06 integration.** The [66d7351f live handoff](s06/authority-handoff/README.md) supplies two passes on that build for resource ownership, shared cancellation, authority views, online approval, catalogue lifecycle and 192 stale-referral route/TTL profiles. Q046, Q048 and Q049 retain independent review and original-comparison obligations.  The S05 and S06 exit reviews are historical records of their tested commits and scopes. Later resolver changes and the combined native authority path require fresh integrated review before advancing to S07. The remote S06 increment adds [explicit child bindings](s06/AUTHORITY.md#delegated-child-lookups): one authoritative hop for an eligible recursive client, bound to the client's most specific view and the parent publication generation. The [paired replay](s06/EXIT.md#referral-and-permission-differences) reports matching cold and warm child answers for that increment; unbound views retain direct referrals. The historical [source-`6cf6a41` candidate rerun](s05/INTEGRATION-2026-12-18-6CF6A41.md) passed native routes, referrals, zone publication, decoding, signed child lookups, signed-negative and iterative ECS controls with 529 default and 534 DNSCrypt-enabled tests. Its machine-readable manifest retains commands, binary and log digests, including one failed helper setup attempt and its corrected reruns. Separate source-bound ECS, TC, CNAME, view, stale, waiter and late-UDP pairs are linked by the [adjudication queue](s05/COMPATIBILITY-ADJUDICATION.md). These checks passed, but the rerun predates later resolver changes and is not current integrated acceptance. See the [open resolver questions](../technitiumdns-rs/Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) and the separate Q040 review in S10. Use the [deviation register](../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv) for current case dispositions and review status.

### Integrated replay at `98bbd67`

<details>
<summary>Historical S05/S06 results, DNSCrypt failure and build identities</summary>

On 19 December 2026 the [signed resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50448174195/job/155659989019) passed both runs of 33 route scenarios. The observer retained 64 reads with an additional RRSIG across the two runs. Keep these differences under `S05-DO-UNVALIDATED-RRSIG`. The [Verify job](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50448174234/job/155659989265) passed the service, IPv6 ECS, held stale refresh, authority, publication, forwarding, admission, referral and source-binding replays twice. It then failed the separate DNSCrypt egress check on the nonvalidating peer DO expectation.

Each S06 pass matched 21 authority cases, 23 publication snapshots, 126 delegation replies and the fallback plus 80 cold/warm route pairs. Each view retained six stricter refusals. The unbound view retained two direct referrals. The bound view completed the child lookup and repeat. These are scoped observations. That replay left direct cache metadata and the full ECS route matrix outstanding. See the [S05 handoff](../technitiumdns-rs/Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) for later Q027 and Q043 evidence.

| Replay identity | Git object or SHA-256 |
|---|---|
| Source commit | `98bbd67ddd241cf3b156004d122d028bd3d648c1` |
| Crates tree | `5b629614c5e10e11fca485bcc17ed88c2e786900` |
| Workspace Cargo.lock | `a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934` |
| Default daemon | `5935e8d03701fa6f5fe5df8efc95a041e8bb3bbcceaf128a1ac4923f1b6fa25d` |
| Fixture-root daemon | `285c8afaf26e86dd519523a554ac00abecec714220f3de8b867bde595eb92295` |
| Signed peer | `11e85ce46cbc4aa433c5f919de37c10d1a390a51617cfb782c9929982c5039eb` |

</details>

## Early slice revalidation

The [`875966b3` inventory](s03/current-refresh-875966b3/README.md) and [`f698fba4` inventory](s03/current-refresh-f698fba4/README.md) are separate measurements. The latter repeated all 58 profiles and eleven candidate pairs. Its three compiled copies of the resource quiescence decision have no pair credit. The [three harnesses at `a7330b6f`](s03/receive-harness-a7330b6f/README.md) replayed 40 profiles separately from the daemon inventory. Their ten proposed pairs await independent review. The [refresh at `26504c2d`](s03/current-refresh-26504c2d/README.md) rebuilt the 3,335-occurrence inventory and repeated the CLI, listener, HTTP and quiescence campaigns. It records no accepted pairs or release denominator; independent review and S03 acceptance remain open.

The [23 December S00–S04 revalidation](S00-S04-REVALIDATION.md) reproduced the 24 frozen TTL results, the Linux package and the codec checks. On the default Linux daemon built from `b83dc4c1`, all 373 transport cases ran twice under instrumentation and twice on the packaged MSRV build. The [primary S03 ledger](s03/current/ledger.json) records 265 candidate pairs and 125 open slots. The [decision coverage review](../technitiumdns-rs/Technitium-Rust-Decision-Coverage.md#dns-policy-and-resolver-decisions) counts 66 supplementary S03 transport candidates separately. The [shared-file ledger](s03/current/shared-pairs.json) spans multiple owners and records 102 candidate pairs and 670 open slots. Of those open slots, 92 lack linked counters. The [EDE length campaign](s03/current/EDE-OPTIONS.md) adds one source-slot candidate with separate pairs in both mapped retain copies. The [ECS length comparison](s03/current/ECS-PATTERN-HARDWARE.md) overlaps an existing slot. The [construction review](s03/current/ECS-CONSTRUCTION.md) leaves two unobserved outcomes pending independent review. Neither changes the totals. The [65-file release inventory](s03/current/RELEASE-INVENTORY.md) covers 2,651 compiled slots. Independent review and the critical coverage denominator remain open.

The [S04 revalidation](S00-S04-REVALIDATION.md#s04-policy) reproduced 13 test-build pairs. Four of five mapped release feed decisions had complementary outcomes. The daemon restored publication times and digests on restart. The [Q022 checks](../technitiumdns-rs/Technitium-Rust-DNS-Checks.md#q022--partial-list-refresh) keep original clock evidence and concurrent S09 edits separate from those results.

## Comparative test results

**Verification.** At `ba9cdf55` the [integrated verifier](README.md#earlier-verification-results) passed through S07 transfer checks after the signature-expiry correction. A passing replay can reproduce a known difference in replies, peer work or cache state. The [Q045 comparison](s03/Q045-REVIEW-HANDOFF.md) and [92 pending S05 decisions](s05/COMPATIBILITY-ADJUDICATION.md) still require independent review. S01 and S03–S06 remain open.

<details>
<summary>Test results by build</summary>

- The recorded [workspace environment verification](material-improvements/TEST-ENVIRONMENT.md) records 1,126 passing tests with 16 explicitly ignored tests, plus locked MSRV build and Clippy passes. The [recorded integrated replay](s05/integrated-forwarder-68dc24e0/README.md) passed 57 release integration tests; signed cache schedules covered 776 fresh resolver daemons, and default cache/reuse schedules covered 80 more. These are distinct verification scopes.

- The [version 2 report checks](material-improvements/README.md#consolidated-resource-reporting-at-909a835d) passed the locked resolver, transport and daemon package tests, strict workspace Clippy and formatting. The [earlier managed connection build](material-improvements/README.md#managed-upstream-connection-ownership) recorded 1,105 passing workspace tests with 16 ignored and 171 DNSCrypt daemon tests with four ignored.
- At `a7330b6f` the [forwarder replay](s05/integrated-forwarder-a7330b6f/README.md) passed 57 release tests. Each signed pass retained 32 signature differences. An [earlier concurrent cache trial](s05/integrated-forwarder-8c282fed/README.md#timing-and-reproduction) returned stale data instead of the changed CNAME chain. Serial reruns passed. After [preparing ECS configuration once per route](material-improvements/README.md#ecs-stale-refresh-at-79e55d3b), all four concurrent runs returned the zero-TTL CNAME and target A, then recovered the fresh address at the same 200 ms stale wait. The [cache replay at `a7330b6f`](s05/cache-state-a7330b6f/report.json) covered 13 schedules in 52 trials.
- At `bb03ab7b` the [resolver suite](s05/RFC8198-IMPLEMENTATION-CORRECTIONS.md#candidate-checks) passed, including 17 ordinary denial tests. The [subsequent workspace run](s05/COMPATIBILITY-ADJUDICATION.md#ordinary-dnssec-denial-validation) recorded 1,080 passes and 16 ignored tests with default features. All-target Clippy passed with default features and with DNSCrypt.
- The [native resolver update](s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-a-controls) reports 129 passing library tests and two daemon snapshot tests. Matched comparisons and performance measurements remain open.
- The [24 December validation](s03/VALIDATION-2026-12-24.md) records 1,038 passing default workspace tests and 161 passing DNSCrypt-enabled daemon tests. The suites have different scopes.
- At [`a8e10c6c`](https://github.com/arthurianresolve/technitiumdns-rs/commit/a8e10c6c6a8b8ca6e8ac5e5fd56d5a457a68db38), 954 offline tests and 16 [performance-tool tests](../tools/perf/) passed.
- The [workspace runs at `68700e9`](s05/DOQ-REUSE-AND-CACHE-PRESSURE.md#reproduction-and-review) recorded 995 passing tests with default features and 1,000 with DNSCrypt enabled, with 15 ignored in each configuration. Both passed strict Clippy. The [S00–S04 revalidation](S00-S04-REVALIDATION.md) records subsequent transport and feed checks.

</details>

The pre-merge [integrated forwarding](s05/integrated-forwarder-68dc24e0/README.md), [signed caches](s05/cache-signed-68dc24e0/README.md), [default caches and UDP reuse](s05/cache-default-68dc24e0/README.md), S03 cohort and [S04 policy/feed reconciliation](s04/policy-68dc24e0/README.md) passed at their recorded revisions. The integrated comparison includes 57 release forwarding tests. The broader S05 audit at `fb8e0476` had 9 of 42 followups passing and 33 stale; those totals do not qualify the merged tree. The later [denial/lifetime tranche](s05/denial-corpus-68dc24e0/README.md) and handoffs also retain their pre-merge scope. [Quiescence-copy attribution](s03/current-refresh-68dc24e0/QUIESCENCE-COPIES.md) keeps native and explicit-forwarder counter blocks separate. See the [checkpoint](material-improvements/REQUALIFICATION-CHECKPOINT.md) for pending captures and excluded VM108 attempts. This update adds no green superiority claim, accepted MC/DC pair, slice acceptance or independent approval.

## Improvement verification

The [resolver crate verification](s05/resolver-crate-7a0ed8c8.md) passed 259 tests with one ignored at `7a0ed8c8` under Rust 1.99.1. Original-runtime comparisons and integrated S05/S06 acceptance remain open.

On the earlier candidate, the locked Rust 1.99.1 workspace build and default workspace test suite passed. Workspace all-target Clippy passed with `-D warnings`; optional DNSCrypt Clippy, workspace DNSCrypt-filtered tests, `tdns-dnscrypt` tests (11 passed), feature build, daemon admin check and Node admin tests passed. Clippy and DNSCrypt runs used debug symbols and incremental compilation disabled to fit available build filesystems. Q046 counter integration and EDE order/boundary regressions passed. The [current Q046 replay](material-improvements/q046-ownership-follow-up.md#reproduction) rejected 14 original and 25 candidate controls.

At `68857437`, [integrated forwarding](s05/integrated-forwarder-68857437/README.md) passed 61 release tests. The [default cache and UDP checks](s05/cache-default-68857437/README.md) and [plain retry replay](s05/plain-retry-cache/README.md) passed on the same release executable. At that revision verification next stopped at the S03 source inventory. The Q046 pair has its own source-bound evidence. Exact pinned-server EDE boundary and completion-order cases remain unrun. The older record covers only large-diagnostic overflow.

The [schema 4 authority handoff](s06/authority-handoff/README.md)
was captured again at `ddabd54e`: 212 fresh processes cover resource reports,
shared cancellation, view isolation, online approval, catalogue publication
and stale referral recovery across twelve native positions. The
[Q040 complement](s05/denial-handoff/README.md) was also recaptured:
52 fresh processes, 142 resolver replies and 142 interleaved local authority
controls. Both reports pass their source-bound checks on the `b272ca45`
runtime. Their product findings and independent review remain open. Other
affected campaigns require their own fresh replay; these two passes do not
qualify the complete matrix.
