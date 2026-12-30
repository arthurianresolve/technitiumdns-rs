# DNS policy and resolver verification

**Revision 0.36 · Q021–Q028, Q043–Q045 and Q047** · See the [register](Technitium-Rust-Behaviour-Questions.tsv) for first-gate status and the linked reviews for limits.
[Slice gates](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) · [Behaviour questions](Technitium-Rust-Behaviour-Questions.tsv) · [Decision scope](Technitium-Rust-Decision-Scope.tsv)

The register assigns 22 cases to Q021–Q028 and Q043, including failure caching (`S05-FAILURE-001`) under Q027. This guide also covers [minimized NS negatives](#s05-minimized-ns-negative-results) under Q044 and [wildcard UDP](#q045--wildcard-udp-destination-identity) under Q045. [Q047](#q047--feed-edits-during-refresh) shares `S04-LISTS-001` with Q022. Live eviction (`S05-CACHE-ADMISSION-001`) and maintenance (`S05-CACHE-MAINTENANCE-001`) are additional resolver checks. Compare each case with the pinned server where an equivalent control exists.

The [S05 handoff](Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) links the [134-test forwarding run](../evidence/s05/integrated-forwarder-b142287c/build.json) and [authority checks](../evidence/s06/authority-handoff/b142287c-report.json.gz) at `b142287c`. See the [selected reports](../evidence/README.md#selected-reports) for companion builds. Review [caller deadlines](#q026--client-deadlines-on-a-shared-lookup) separately from [stale recovery](#q027--stale-answer-followed-by-recovery).

The [S06 review](../evidence/s06/EXIT.md) records the native reruns for [Q024](../evidence/s06/EXIT.md#single-edits) and [Q025](../evidence/s06/EXIT.md#q025-admission). For S06 repeat Q021 alongside [bounded name decoding](Technitium-Rust-Authority-Checks.md#q036-bounded-wire-decoding). Retain separate evidence for serialization size and decoding work. Repeat Q024 and Q025 during [zone publication](Technitium-Rust-Authority-Checks.md#q034-zone-publication). Include the native answer while a distinct miss consumes the last worker.

For the optional transport, run the [separate DNSCrypt cases](Technitium-Rust-DNSCrypt.md#verification-plan). Review [signed Q021 and Q033, Q031 source binding and overload results](../evidence/dnscrypt/REVIEW.md). Repeat the namespace controls on any change to source handling and retain a separate matched-load S15 run.

The [cache replay at `b142287c`](../evidence/s05/cache-state-b142287c/report.json)
covers 13 nonvalidating schedules in 52 trials. The [earlier authority-integrated follow-up](../evidence/s05/cache-state/README.md)
separately covers UDP port reuse and signed A/AAAA stale replay alongside local authority.

## How to run the cases

- Use two isolated reference instances, disposable peers and independent observers. Restore initial state between variants. Record the input, case and variant IDs, build, policy and route generations, clock, observer window and peer counts. Repeat the reference capture before freezing the reviewed expectations. Follow the [evidence rules](Technitium-Rust-Architecture.md#evidence-for-each-assertion).
- For upstream work use a privately served `lab.example.com` with disposable peers and no path to public DNS. Confirm an uncached control question reaches each intended peer. Keep `.test` for explicit local or special-zone cases. The [special-zone list](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/SpecialZoneManager.cs#L164-L175) and [lookup](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/SpecialZoneManager.cs#L208-L230) can otherwise supply a local negative answer. Use the same setup for [Q031 and Q033](Technitium-Rust-Operational-Resilience.md).
- For concurrent cases, use peer barriers and timestamp dispatch, joining, deadlines, resolution, cache publication and cleanup. Record per-client DNS IDs and worker IDs separately. A missed ordering or incomplete observer leaves that assertion open. A timeout alone does not establish a deliberate drop.
- The numbered question belongs to its first gate. Link later integration reruns to the same IDs with a new run and backend label. Keep candidate-only resource requirements and optional features separate from observed .NET behaviour.
- Each **control** below changes a disposable result. Require the comparator to reject it for the named reason. Preserve the reference intact.

## Q021 · UDP size and record encoding

**S02 preparation, S03 socket gate, S07 transfer rerun.** Use the [SOA codec](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ResourceRecords/DnsSOARecordData.cs#L82-L101), [record lengths](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ResourceRecords/DnsResourceRecordData.cs#L84-L109) and [UDP reply paths](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2035-L2099). Adapt Numa's [response size test](https://github.com/razvandimescu/numa/blob/1b4e36783d644c97bc883cb0b8da0be3d04a9ad0/fuzz/fuzz_targets/serialize_budget.rs#L19-L85) and [compressed SOA example](https://github.com/razvandimescu/numa/blob/1b4e36783d644c97bc883cb0b8da0be3d04a9ad0/tests/soa_compression_bug.rs#L77).

- `S03-UDP-001`. Encode the same SOA with compressed and uncompressed primary and mailbox names, followed by a distinct record. Move the names by changing the earlier layout. Reparse independently and check both names, all five numbers, encoded RDLENGTH and the next record. Compare semantics across valid compression layouts. Check TCP framing separately.
- `S03-UDP-002`. Generate valid responses one byte below, exactly at and one byte above the effective limit. Vary absent EDNS, advertised sizes below 512 and sizes on either side of the configured server cap. Measure the final datagram length, TC, RCODE, OPT and section contents. Exercise MX, SRV, SVCB and HTTPS with removable glue and with an answer still too large. Compare with TCP. Fuzz the serializer over these inputs with a bounded seed set and retain reduced failures.
- In S07 vary TSIG independently. Compare equal-serial IXFR with an older serial and an oversized delta. A single SOA with TC clear can be ambiguous. Record both serials and have the driver explicitly request the TCP transfer. Check [delta construction](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L2602-L2670).

**Control.** Reject a shifted record boundary and a datagram exceeding the negotiated limit by one byte.

The development-only [UDP response budget fuzzer](../fuzz/README.md#public-udp-response-budget)
mutates the client offer, server cap and response independently. It checks reply
correlation, negotiated size, TC and preservation of whole answer and authority
sections. A bounded run supplements the socket cases and the S07 transfer rerun.

## Q045 · Wildcard UDP destination identity

`S03-UDP-DEST-001`. Two pinned-original and two Rust runs per binding compared reordered UDP replies. Replies preserved the queried endpoint on wildcard IPv4, concrete IPv4 and IPv6 loopback. For a link-local IPv6 destination the original observed the address without its scope, logged a source socket bind failure and sent from loopback on an ephemeral port. Rust preserved the interface scope and listening port. The scoped endpoint-preservation deviation has an independent disposition; Q045 remains open for structural coverage and S03 acceptance. [Runtime comparison](../evidence/s03/WILDCARD-UDP.md)

The [follow-up](../evidence/s03/FOLLOWUP-2026-12-22.md) repeated the 12 replies per implementation and checked destination counts with a C# controller and a separate Rust ingress probe. These development-only counters measure handler calls. The daemon comparison uses listener policy to verify the Rust request context. Neither daemon exposes production destination statistics. See the [UDP decision inventory](../evidence/s03/UDP-DEST-SITE-INVENTORY.md) for the limits of the compiled observations.

The [Rust revalidation](../evidence/S00-S04-REVALIDATION.md#s03-transport) repeated all five handler counts in two runs. Socket checks covered scoped IPv6 replies, port collisions and rebinding. The [D04 and D10 controls](../evidence/s03/current/README.md#additional-boundary-cases) simulated syscall results. The [D07 control](../evidence/s03/current/pktinfo.json) replaced the received IPv4 destination `127.0.0.1` with `0.0.0.0` in packet metadata. Both builds returned `REFUSED` for loopback and sent no reply for the simulated unspecified address. Slot `106.0` in the [historical ledger](../evidence/s03/current/ledger.json) is superseded by the separate `canonical_peer` decisions in the measured daemon and their [independently reviewed pair vectors](../evidence/s03/canonical-peer-condition-pairs.md#independent-review-disposition). These pairs close only those two decision obligations; they do not revise the historical ledger or close S03-wide coverage. Q045's deviation disposition is recorded; measured release coverage and S03 acceptance remain open.

`S03-UDP-DEST-002`. Each two-interface comparison used two pinned-original and two Rust processes with identical IPv6 link-local addresses on separate links. All 32 client replies per comparison matched the expected DNS bytes. C# added an upstream OPT advertising 1,232 bytes. Compare endpoint behaviour separately.

| Candidate | Rust source endpoints preserved | C# IPv4 endpoints preserved | C# IPv6 replies from queried address | C# IPv6 replies from ephemeral ports |
|---|---:|---:|---:|---:|
| [`4d2ce223`](../evidence/s03/multi-interface-udp/paired-interface-report.json) | 16/16 | 8/8 | 7/8 | 8/8 |
| [`b044931f`](../evidence/s03/multi-interface-udp/paired-interface-report-current.json) | 16/16 | 8/8 | 5/8 | 8/8 |
| [`0ffdc971`](../evidence/s03/multi-interface-udp/paired-interface-report-current-0ffdc971.json) | 16/16 | 8/8 | 5/8 | 8/8 |
| [`40e09723`](../evidence/s03/multi-interface-udp/paired-interface-report-current-40e09723.json) | 16/16 | 8/8 | 5/8 | 8/8 |
| [`a286832d`](../evidence/s03/multi-interface-udp/paired-interface-report-current-a286832d.json) | 16/16 | 8/8 | 5/8 | 8/8 |
| [`c1ee97d7`](../evidence/s03/multi-interface-udp/paired-interface-report-current-c1ee97d7.json) | 16/16 | 8/8 | 5/8 | 8/8 |

The final four rows use fresh Rust repetitions and the same two retained C# captures from `b044931f`. Count the original observations once.

C# retained the receiving scope and logged four unscoped bind failures per IPv6 phase. Its counters recorded two IPv4 rows and one unscoped IPv6 row with four events. The paired Rust counters aggregate UDP events. The separate `S03-UDP-DEST-001` ingress probe supplies destination counts. The [Q045 handoff](../evidence/s03/Q045-REVIEW-HANDOFF.md) records the approved deviation, retest conditions and unresolved source variation. Q045 measured release coverage and S03 acceptance remain open.

The [Rust-only replay at `b142287c`](../evidence/s03/current-refresh-b142287c/multi-interface-udp.json) covers two repetitions and seven rejected controls. Keep it separate from the paired table.

The [client-admission replay at `1773846f`](../evidence/s03/multi-interface-udp/report-after-client-admission.json) verified 16 Rust replies across four daemons, both completion orders, scoped sources, selected listener groups, exact UDP counter changes and rebinding. The [transport snapshot](../evidence/s03/TRANSPORT-COUNTERS.md) counts events by transport, without destination labels. The [loopback listener candidates](../evidence/s03/listener-socket-pairs/README.md) isolate port, address and scope comparisons under `S03-LISTENER-SOCKET-001`; they do not establish link-local behaviour.

## Q022 · Partial list refresh

**S04.** Exercise the [core refresh](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/BlockListZoneManager.cs#L606-L678) and [Advanced Blocking refresh](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L1210-L1319) separately. Use the distinctions in [Pi-hole list status](https://docs.pi-hole.net/database/domain-database/) and [AdGuard Home update tests](https://github.com/AdguardTeam/AdGuardHome/blob/16b274dc17dddf2219cfb8bf20f5e2be68cc006e/internal/filtering/filter_internal_test.go#L54-L142).

- `S04-LISTS-001`. Give feeds A and B unique names and a shared marker. Change A while B returns 304, identical bytes with 200, or an error. Repeat an unavailable B with no prior file. Record each feed’s HTTP activity and quiet windows, file digest, modification time, parsed entries and active answers before refresh, after publication and after restart. Check the aggregate Core clock within each initial and update window.
- `S04-LISTS-002`. Serve empty, wholly invalid and partially valid 200 responses independently. Include a plain domain, a hosts entry, an Adblock exception and a rule with a modifier. Record accepted and ignored examples, duplicate handling, and decisions for the name and a child. Compare [core parsing](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/BlockListZoneManager.cs#L370-L414) with [app parsing](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L1612-L1684). Keep transport success, parser acceptance and publication separate.

**Controls.** Remove B's attribution while A still blocks the shared marker. Separately change the original to retain B after an empty or invalid 200. Reject both changes. For each backend check the original digest, modification time and B membership before applying the [reviewed Rust retention rule](../evidence/s04/REVIEW-02.md#q022-retention). Carry [Q022-CHECK-TIME](../evidence/s04/REVIEW-02.md#q022-check-time) separately. An HTTP request or file modification time cannot establish an internal check timestamp.

**Rust feed diagnostics.** The [`9e1a641` candidate](../evidence/s04/FEED-STATUS-CANDIDATE.md) tracks fetch attempts separately from confirmed publication. When directory sync fails, it reports pending sync and withholds the publication time. The [daemon runs](../evidence/s04/feed-status/daemon.json) recorded twelve HTTP exchanges across four processes. Feed A retained its second publication on 304. Feed B retained its first through 503 and a comment-only response. Restart restored both publication times and digests with no fetch attempt recorded during the observation window. The [release decision trials](../evidence/S00-S04-REVALIDATION.md#s04-policy) leave the byte-limit guard open. Independent review of the clock scope and `S04-FEED-STATUS` remains open.

## Q047 · Feed edits during refresh

[`ManagedFeed::reconfigure`](../crates/tdns-engine/src/feeds.rs#L128-L220) checks the configuration generation under the writer lock. [Rust regressions](../crates/tdns-engine/tests/feed_refresh.rs) verify that queued refreshes serialize and obsolete downloads return `Superseded`, including after A → B → A. Identical settings retain the generation.

| Pinned Technitium schedule | Observation | Review boundary |
|---|---|---|
| [Manual URL changes](../evidence/s04/FEED-PUBLICATION.md#url-edits-during-a-held-download) | The delayed response overwrote A’s file after switching to B and published after A → B → A. | [Approval](../evidence/s04/Q047-DEVIATION-DISPOSITION-REVIEW.md) covers these two URL schedules only. |
| [Manual parser and enable edits](../evidence/s04/FEED-PUBLICATION.md#held-parser-and-enabled-state-transitions) | Ten trials in 20 processes used `!URL`, `#URL` and a canary feed. They checked settings, membership, validators, cache and restart, including reversal and no-op edits. | Independent review remains open. |
| [Startup and edit-triggered refresh](../evidence/s04/FEED-PUBLICATION.md#automatic-startup-and-edit-triggered-refreshes) | Ten more trials in 20 processes showed that an older held download could overwrite a newer response. | Compare Rust daemon scheduling and DNS replies separately. |
| [Periodic refresh with edits](../evidence/s04/periodic-edits-23cf44db/README.md) | Five schedules ran twice through the real one-hour timer. Across 20 original processes, 726 readbacks and 100 HTTP requests matched the precommitted model. | The original could still publish obsolete data. Rust scheduler and API parity, internal per-feed times and full-scope review remain open. |

**S09 rerun of Q022 and Q047.** Use the [Pi-hole comparison](Technitium-Rust-Source-Audit.md#pi-hole-stable-release-supplement--20-december-2026) to extend `S04-LISTS-001` to group reassignment, removal, concurrent writers and restart. Reconcile the rules with the persisted management configuration. Record the last fetch attempt separately from the last successful publication. The library tests leave these transactions open.

**Additional control.** In a copied publication result, restore a removed feed or apply old group membership after a newer edit. Require rejection even if another feed produces the same DNS answer.

## Q023 · Explain the filtering decision

**S04, repeat in S08.** Compare [core reports](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/BlockListZoneManager.cs#L860-L892) with [group and rule reports](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L578-L632). Adapt [AdGuard Home's client and type selection](https://github.com/AdguardTeam/AdGuardHome/blob/16b274dc17dddf2219cfb8bf20f5e2be68cc006e/internal/filtering/http.go#L506-L595) and [TelltaleDNS's comparison with the serving path](https://github.com/paimonsoror/telltaledns/blob/590beb273a19640bc174c5bf62c67bba3ee881f9/crates/telltale/src/explain/tests.rs#L195-L252).

- `S04-EXPLAIN-001`. Block one name through two feeds, remove just one source and repeat with a warm cache. Check the decision, matching sources and number of answers or extended DNS errors (EDE) independently.
- `S04-EXPLAIN-002`. Hold the blocked address fixed while varying group, explicit domain, list, regex and an allow exception. Compare A with and without EDNS and a separate TXT query. Toggle reporting. Record the winning rule, group and route internally and compare actual disclosure on the wire and in redacted S08 output.

**Local saved policy.** Repeat both cases with [`tdnsd policy check`](../README.md#check-a-saved-filtering-policy). Inspect the effective rule even when wire reporting is disabled. Compare group selection on DS, ordered CNAME termination, unavailable feed failures and redacted output. Check zero resolver entries against positive serving controls and confirm that the process neither opens an upstream connection nor updates feed files. Keep this CLI extension separate from the original wire observations, S08 logs and S09 management surface.

**Control.** Swap source labels while retaining the same answer. Fail attribution. Keep diagnostic traces test-only and use synthetic list URLs.

## Q024 · Configuration impact

**S04 comparison, optional S09 preview.** Follow [group selection](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L283-L355) and [forwarding decisions](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedForwardingApp/App.cs#L173-L214). Adapt the [TelltaleDNS route and no-change checks](https://github.com/paimonsoror/telltaledns/blob/590beb273a19640bc174c5bf62c67bba3ee881f9/crates/telltale/src/simulate/tests.rs#L355-L390).

- `S04-IMPACT-001`. Replay a fixed synthetic corpus under the same snapshot twice. Include overlapping groups, local records and a forwarding rule. Require no changes. Mark entries with missing client or listener context unknown and report their count.
- `S04-IMPACT-002`. Change one list exception, route or local answer per variant. Compare before and after decisions per query and group. Count newly allowed, newly blocked, route changes, answer changes, unchanged and unknown. Report overlapping changes as flags and count each changed query once. Include a route change with equal answer bytes. Verify affected and unaffected groups through isolated execution. Repeat local answers in S06.

**Control.** Suppress a route change with equal answers. Require a mismatch. The mandatory test compares two configurations using the test harness. If an operator preview is built, evaluate immutable snapshots offline without upstream traffic, live cache access or publication. Compare its predictions with those independent runs. Missing data stays unknown. Do not predict latency, DNSSEC results or future traffic. Deferring the preview leaves the existing v15 contract intact.

If S08/S09 adds an operator query diagnosis, use [Numa's presentation](https://github.com/razvandimescu/numa/blob/1b4e36783d644c97bc883cb0b8da0be3d04a9ad0/src/api.rs#L413-L505) as a reference. Report the actual dispatcher decision with the query type, client and listener context. Verify route attribution with `S04-IMPACT-002` and cache and answer origin with `S08-ORIGIN-001`. Make live upstream probes explicit.

## Q025 · Admission under load

Repeat the [Q046 resource checks](Technitium-Material-Improvements.md#resource-reports) alongside Q025 and Q026. Hold a worker and attach two callers. Cancel one, sample while the other waits and compare actual peer requests and task ownership after release. Distinguish the foreground queue from attached callers and from background permits. Run native and explicit-peer modes separately. A busy collection cannot establish that all owners have released their permits.

**S05, repeat local answers in S06.** Use [Technitium's queue and task map](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5000-L5025). Adapt [Numa's admission tests](https://github.com/razvandimescu/numa/blob/1b4e36783d644c97bc883cb0b8da0be3d04a9ad0/src/ctx.rs#L4194-L4286) with Technitium's policy views.

- `S05-ADMISSION-001`. Hold a cold miss at a controlled peer with a small, declared work limit. Join an eligible same-view request on another transport. Repeat with a different view and a distinct name. Record map entries, active and queued work, waiting clients, peer calls and each outcome. Check independent bounds for workers and waiters. Confirm that rejected work leaves no orphaned entry. Capture the reference's actual saturation point and response, including possible silence.
- `S05-ADMISSION-002`. At the limit, request a warm answer and local data. Release the peer, observe cleanup, then retry a previously excluded miss. Repeat with cancellation. Use a deterministic capacity barrier in the adapter test and observe actual queue occupancy in the integrated run.
- `S05-CACHE-ADMISSION-001`. Fill the explicit-peer answer cache with live entries in distinct views and scopes. Admit a new answer at both entry and byte limits, reject an answer larger than the whole byte budget, and confirm the evicted name reaches the controlled peer again. Check expiry, stale reclamation, ECS selection and accounting. The [original admission capture](../evidence/s05/CACHE-ADMISSION-REVIEW.md#pinned-full-live-cache-comparison) retained both live names at a one-entry limit. The default Rust FIFO policy evicts the older name on admission. With `--forwarder-cache-sieve`, vary fresh hits and scan pressure under the same budgets. The [64-entry trial](../evidence/s05/ETCHDNS-FORWARDING.md#s05-cache-admission-001) measured 736 repeat hot queries with FIFO and zero with SIEVE. Repeat the [all-visited trial](../evidence/s05/sieve-pressure-7d5d2f89/README.md) at the cursor boundary, including missing and wrapped keys. Check that the 256-mark budget applies across victims and that subsequent hits retain their original deadlines. Measure contended daemon latency separately. Test the [Rust byte budget](../evidence/s05/CACHE-ADMISSION-REVIEW.md#byte-budget-boundary) separately.
- `S05-CACHE-MAINTENANCE-001`. Replay [the six-query schedule](../evidence/s05/CACHE-ADMISSION-REVIEW.md#pinned-maintenance-phase-follow-up) with explicit maintenance on the original after query four. Both runs returned the same A answers and peer counts `[1, 0, 1, 0, 0, 1]`. The original removed the older name during maintenance. The Rust daemon test did not observe occupancy. Keep the eviction timing difference under review. The separate [native pressure trials](../evidence/s05/DOQ-REUSE-AND-CACHE-PRESSURE.md#s05-cache-maintenance-001) cover entry and byte limits, expired victims and FIFO fallback. Check expired entries at positions 16 and 17, ordered deadlines, multiple victims and unexpired stale windows. Reconcile retained bytes and ECS indexes with the next lookup. The [mixed-TTL replay](../evidence/s15/doq-cache-qualification/README.md#mixed-ttl-native-cache-pressure) measures the additional peer work under pressure.

**Native background limits.** For `S05-ADMISSION-001/002`, [hold prefetch and refresh peers](../crates/tdns-resolver/src/pool/tests/background.rs) separately and together. Vary `foreground_reserved` from zero through `workers` and each class cap (`prefetch_workers`, `refresh_workers`) between omitted, zero and positive. Omitted caps allow up to `workers`. Zero blocks new starts for that class. Reject values above `workers`. Verify that background work never queues or exceeds `workers - foreground_reserved`, a foreground miss can use reserved capacity and only foreground work uses the configured queue. Check fresh and eligible stale replies when background admission fails. The [integrated admission replay](../evidence/s05/background-87ce2fb2/README.md) measured the one-worker queue against Technitium. Eight three-worker trials reconciled background refusal, a stale join, mixed UDP/TCP callers, 384 drops and successful retries.

**`S05-OBSERVABILITY-001`.** Compare [native counters](../crates/tdns-resolver/src/counters.rs) with controlled peer traffic and task state after work settles. Repeat the [daemon signal test](../crates/tdnsd/tests/transport_counters.rs) with and without native resolution. Check all 16 fields for saturation and reset on reconfiguration. A snapshot reads each field separately.

| Events | Expected accounting |
|---|---|
| Requests and cache results | Count pool entry once. Only a completed fresh cache return is a hit. Every other completed result is a miss, including errors and stale replies. Count returned stale replies separately. Cancellation can leave a request without a completion. |
| Sharing and worker starts | Count callers joining existing work, excluding internal prefetch attempts. Count each new worker once by class, including queued foreground work. |
| Failures and refusals | Worker errors count as worker failures. Prefetch and refresh errors also count as refresh failures, as do background results carrying a diagnostic. Separate rejected waiter, worker or queue, aggregate background and per-class attempts. Optional prefetch can be rejected on a successful cache hit. |
| Upstream attempts | Count native adapter calls including validation work. Track UDP retransmissions and TCP fallback inside a call separately from the counter. |

**Control.** Keep client replies unchanged and leave one occupied slot after cleanup. Require detection before the recovery run. A test double cannot establish reference overload behaviour.

The [native library replay at `1c88bd37`](../evidence/s05/native-waiter-lifecycle-client-admission-refresh/README.md) recorded 2,128 snapshots in 26 processes. At limits of 1, 2, 4 and 512 each attached caller held a receiver and waiter permit. The held worker survived cancellation and published a warm answer even after every caller left. The [pinned original](../evidence/s05/original-waiter-lifecycle/README.md) attached up to 513 callers to one task in 14 processes. That was the largest trial. Its capacity beyond 513 remains unknown.

Check [encrypted-client admission](../evidence/s03/CLIENT-FAIRNESS.md) separately from native worker, queue and waiter capacity. Hold one client at each connection, request and resolver-waiter limit. Check progress for a second client, warm and local replies, rejection reasons, ownership through the response write and capacity after cancellation. Repeat with the separate trusted-PROXY path.

The [cache-maintenance replay](../evidence/s05/cache-maintenance-admission-refresh/README.md) matched eight pressure replies and two local answers in two daemons. Six library processes checked refreshed expiry, byte-pressure eviction and FIFO fallback. Keep those internal observations separate from daemon packet results.

## Q026 · Client deadlines on a shared lookup

**S05.** Compare [per-client waits](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5026-L5092) and [worker cleanup](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5280-L5283). Adapt [TelltaleDNS's late waiter scenarios](https://github.com/paimonsoror/telltaledns/blob/590beb273a19640bc174c5bf62c67bba3ee881f9/crates/telltale/src/pipeline_flight_tests.rs#L324-L405) without prescribing retry counts.

- `S05-SHARING-001`. Admit client A, then B for the same eligible lookup. Give them different IDs. Release the peer after A's deadline and before B's. Repeat with stale data available. Check the original deadlines, observed replies, retry attempts and the point at which the worker finishes. For [explicit multi-target forwarding](../evidence/s05/ETCHDNS-FORWARDING.md#s05-sharing-001), vary the spelling of an unsigned A question. Same-address callers shared one request per peer. Different addresses produced two. Verify each caller’s original spelling and ID on timeout, success and warm reuse.
- `S05-SHARING-002`. In separate variants disconnect A, cancel B, then let all clients expire. Distinguish client disconnect from observed server cancellation. Check that one caller leaving does not discard work still required by another. After completion inspect the map and issue a new uncached request with its full budget.

**Control.** Exchange client IDs or restart B's timeout at A's expiry. Both must fail even if the answer data matches.

For `S05-SHARING-001/002`, join an admitted prefetch or refresh for the same key at capacity. Check the waiter limits before joining. Cancel the last caller while the peer is held. The [worker](../crates/tdns-resolver/src/pool.rs) must retain its permits through publication and release them on completion or timeout. Verify a warm read after successful publication, no second worker start and no leaked permit. Distinguish cancellation of the [library waiter](../crates/tdns-resolver/src/pool/tests/background.rs) from a disconnected socket.

The [caller schedule](../evidence/s05/waiter-deadlines-b142287c/report.json) matched all 32 reply hashes and the [retry schedule](../evidence/s05/waiter-retry-deadlines-266af6cb/report.json) all 56. Upstream DO differed in ten and 18 profiles respectively. Q026 remains open for worker cleanup and independent review. Preserve [missed attachment and late sends](../evidence/s05/ACCOUNTING-REFRESH.md#collection-limits) when assessing timing stability.

The two earlier deadline schedules used 2,000 ms callers, all four UDP/TCP caller pairings and a controlled UDP peer. A later caller survived the first timeout and a warm read added no peer work.

| Schedule | Observation | Boundary |
|---|---|---|
| [6,000 ms worker](../evidence/s05/waiter-deadlines-admission-refresh/README.md) | 32 processes, 104 recorded replies. The first EDNS attempt remains live through the first caller’s timeout. | Verify receiver release and warm object selection separately. |
| [4,000 ms default worker](../evidence/s05/waiter-retry-deadlines-admission-refresh/README.md) | 56 processes, 176 recorded replies. All 56 paired reply hashes matched across both late-EDNS orders. | Check EDNS and plain retry endpoints and IDs separately. |

Repeat with a disconnected TCP caller, additional expiry orders and representative mixed load. Library future cancellation and daemon socket closure have different observations. The [earlier replay history](Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) preserves the counter, pool and encrypted-route builds.

## S05 minimized NS negative results

The [adjacent cache replay](../evidence/s05/minimized-cache/README.md) at `f9919b53` checks signed A and AAAA denials at the same owner, then NS, A and AAAA at the existing NSEC endpoint. Require the exact signed address after NS NODATA. All 32 warm reads preserved the records with zero peer queries. Keep the original forwarded A observation separate from these iterative checks.

- `S05-NEG-MINIMIZED-001` (Q044). Preserve same-owner, same-class NS NXDOMAIN for the original question during QNAME minimization. Keep NS NODATA, different owners and different classes distinct. Cover both recursor negative-result variants, valid and invalid signatures and denials, validation off/on, cold/warm reads, CD, checked after CD and DO clear. Require a terminal NS lookup without a terminal A lookup, retained SOA/proofs and bounded warm peer work. The [original failure and fix](../evidence/s05/RESOLVER-MINIMIZED-NXDOMAIN.md) were checked again at `68700e9`. The [pre-fix daemon](../evidence/s05/resolver-iterative-nxdomain-before-eca6ffa-peer-68700e9.json) reproduced SERVFAIL. The [first run](../evidence/s05/resolver-iterative-nxdomain-68700e9-a.json) and [repeat](../evidence/s05/resolver-iterative-nxdomain-68700e9-b.json) passed 36 scenarios each, with 360 replies in total. Functional evidence grants no MC/DC credit.

## Q027 · Stale answer followed by recovery

**Changed CNAME under load.** At `8c282fed` a [concurrent refresh](../evidence/s05/integrated-forwarder-8c282fed/README.md#timing-and-reproduction) served the old A answer. After [preparing the ECS configuration once per route](../evidence/material-improvements/README.md#ecs-stale-refresh-at-79e55d3b), all four concurrent trials returned the zero-TTL CNAME and target A before recovery. The stale wait remained 200 ms. Keep that timing evidence separate from the serial cache replay.

**Default native UDP policy.** At `8c282fed` the [corrected observer](../evidence/s05/RESOLVER-STALE-REFERRAL.md#replay-at-8c282fed) matched two stock runs. After an NS-only refresh, [both reads](../evidence/s05/resolver-stale-referral-cache-8c282fe.json) returned the same stale A with EDE 3 and TTLs 10 then 9. Each run sent two peer queries and none after the first stale reply. [Fresh replacement](../evidence/s05/resolver-stale-referral-recovery-8c282fe.json) cleared retry in both deadline orders. The pinned original cached empty NOERROR. The [later replay](../evidence/s05/NATIVE-REPLAY-A7330B6F.md#s05-stale-002) confirmed retention and recovery in both orders. Keep `S05-STALE-REFERRAL` pending review.

**Changed CNAME during refresh.** In the [two-worker run](../evidence/s05/integrated-forwarder-8c282fed/README.md#timing-and-reproduction) all four changed-CNAME trials returned the stale A at TTL 30. Two complete serial runs passed with the same 200 ms stale wait and 450 ms peer delay. The [collector](../tools/reference/cache_state_refresh.py) now checks the producer revision and defaults to one worker. The concurrent rerun above passed at the original wait. The earlier timing difference remains unexplained.

**Native reply TTL.** For `S05-STALE-001/002` and `S05-FAILURE-001`, vary [`limits.stale_reply_ttl`](../crates/tdns-resolver/src/config.rs) independently of the stale window, client wait and retry delay. With the setting omitted, check the remaining retry interval rounded up to seconds during backoff and 30 seconds otherwise. Test zero, a value above the original TTL and 86,400 seconds. Reject 86,401. Verify the advertised TTL without moving retry, expiry or publication deadlines.

The [pool regression](../crates/tdns-resolver/src/pool/tests/background.rs) checked 0, 7 and 300 seconds with refresh disabled and zero upstream attempts. The [configured daemon comparison](../evidence/s05/stale-ttl-d465cf5e/README.md) covered held, failed and successful refreshes. At zero Technitium waited and Rust served stale. After failure Technitium advertised 10 or 15 while Rust kept 7. The [signed outage replay](../evidence/s05/stale-ttl-d465cf5e/README.md#exact-signature-expiry) capped A and AAAA by the [remaining signature lifetime](../crates/tdns-resolver/src/reply.rs#L575-L600) and withheld expired data. The [pinned outage and signed-shape comparisons](../evidence/s05/signed-original-90402015/README.md#outages-and-signed-answer-shapes) separate expiry of direct address signatures from failures with still-valid CNAME-to-AAAA and MX signatures. The [signed replay](../evidence/s05/signed-original-1618ca97/README.md) repeated the signed address and denial outages in 20 processes and the signed alias and MX outages in eight. Review `S05-STALE-REPLY-TTL` independently.

The [native cache-admission comparison at `8c282fed`](../evidence/s05/admission-cache-8c282fed/report.json) covered eight daemons, 48 client replies and 24 observer snapshots over UDP with validation off. Rust cached covering-SOA denials for 20 seconds, kept unrelated-SOA denials out of the answer cache and reused failure backoff. It removed a one-byte EDE while retaining a valid A answer for 30 seconds. The original cached the unrelated denial and returned cached SERVFAIL for the malformed positive case. Repeat these transitions with eligible stale data, other routes and validation enabled. Check reply, retained object and retry state independently.

**S05.** Adapt [Unbound's delayed reply sequence](https://github.com/NLnetLabs/unbound/blob/bb1fdb1c50bdfda3c5f75d1c57dbf6225e7061f9/testdata/serve_expired_client_timeout.rpl#L83-L130). Compare [short waits](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5026-L5057), [early failure](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5188-L5198) and [expiry reset and EDE](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L1042-L1066).

- `S05-STALE-001`. Disable prefetch, prime `age.lab.example.com` with `192.0.2.1`, then expire the entry inside the stale window. Hold a fresh `192.0.2.2` reply until after the first stale response while the worker remains active. Release it and observe completion. Query again before the fresh TTL expires. Record both answers, TTL, EDE, validation status, cache generation and peer count.
- `S05-CACHE-ADMISSION-002`. When an authoritative NoError or SOA-backed NXDOMAIN supersedes a stale answer but cannot be retained, require the [explicit-peer resolver](../crates/tdns-resolver/src/lib.rs) to invalidate the affected cached scope. Replay both a response above the Rust byte budget and a TTL-zero positive answer through a controlled peer; check the delivered reply, cache count and next peer request. Also retain a disjoint live ECS scope after a TTL-zero scoped refresh and prove its warm reply sent no peer request. The [pinned unscoped](../evidence/s05/CACHE-ADMISSION-REVIEW.md#pinned-ttl-zero-stale-refresh) and [two-scope](../evidence/s05/CACHE-ADMISSION-REVIEW.md#pinned-disjoint-ecs-ttl-zero-refresh) captures expose client TTL and internal stale-state differences; the pinned cache path has no matched Rust byte-budget setting. See the [candidate regression review](../evidence/s05/CACHE-ADMISSION-REVIEW.md#successful-refresh-that-cannot-be-retained).
- `S05-STALE-002`. Restore and vary early success, early failure, absence of stale data and expiry beyond the stale limit. Compare effective expiry before and after each run. Reuse the validation controls from `S05-VALIDATION`. Keep the wait threshold, stale lifetime and client TTL distinct. When failure arrives while the entry is eligible, observe its retained retry and repeat with each deadline expiring first. Check that fresh replacement clears the retry. Stock and instrumented Rust daemons covered both deadline orders at `b270ae2`. The original stale-referral capture ends before recovery. [Stale-referral review](../evidence/s05/RESOLVER-STALE-REFERRAL.md#offline-recovery-check-at-9f3b9e2) · [Rust recovery record](../evidence/s05/resolver-stale-referral-recovery-b270ae2.json). The [unsigned TTL-zero replays](../evidence/s05/RESOLVER-STALE-ZERO-DENIAL.md#integrated-replay-at-68700e9) verified covering /16 removal and disjoint /24 retention. The [signed scoped UDP comparison](../evidence/s05/signed-zero-denial/README.md) repeats both denial types, ECS families and validation settings with direct cache observations; other routes and compatibility review remain open.

- `S05-POS-EDE-ADMISSION`. Compare a positive A answer with no EDE, a valid EDE and a one-byte EDE. Check cold and warm RCODE, diagnostic bytes, TTL, cache class and peer counts against the [paired observations](../evidence/s05/RESOLVER-POSITIVE-EDE.md). The [encrypted comparisons](../evidence/s05/encrypted-options/README.md) separate malformed EDE, neutral diagnostics and the treatment of a valid Blocked code. Review those differences independently.
- `S05-STALE-SCOPE-BROAD`. Prime overlapping /16 and /24 answers plus a disjoint control. Return a covering TTL-zero answer during refresh. Compare retained scopes and the next covered and disjoint reads, including whether the peer receives a query.
- `S05-STALE-ZERO-DENIAL`. Repeat with [TTL-zero NXDOMAIN and NODATA](../evidence/s05/RESOLVER-STALE-ZERO-DENIAL.md). Record client SOA TTL, outbound DO, ECS prefixes, retained state and peer counts separately. A matching answer sequence cannot establish cache occupancy.

- `S05-FAILURE-001`. With a controlled peer, let a cold lookup fail, repeat the same route/question/checking mode before and after its failure-cache deadline, and ask a different name and an unchecked DNSSEC query. Record client RCODE/EDE, peer attempts, in-flight work, retained failure count, recovery and behavior when a stale answer exists. Bound failure storage separately from live answers. The [failure-cache review](../evidence/s05/FAILURE-CACHE-REVIEW.md) records paired cold SERVFAIL, cold timeout, EDNS-timeout recovery and concurrent DO=0/DO=1 plain-retry trials. Compare the original's coalesced lookup with Rust's separate proof-aware flights, then recheck the plain retry and EDE during integrated replay. Assess [RFC 9520 §3.2](https://www.rfc-editor.org/rfc/rfc9520.html#section-3.2) separately.

For `S05-FAILURE-001`, compare [adaptive scheduling](Technitium-Rust-Operational-Resilience.md#q033--forwarding-precedence-and-validation) with fixed health delays and per-question backoff. Separate endpoint failures from cancellation of a slower peer and from a cached DNS failure. Verify send times, recovery limits and the answer selected after recovery.

The [sequential plain-retry runs](../evidence/s05/plain-retry-cache/README.md) for `S05-FAILURE-001` varied only client DO. After the first EDNS query timed out, both servers obtained the same unsigned A record on a plain retry. With DO=0, neither contacted the peer on the next read. With DO=1, Technitium cleared response DO and served the cached answer. Rust preserved DO and sent two more peer queries. [Eight cache snapshots](../evidence/s05/plain-retry-cache/observer.json) show that the plain entry remained live but could not satisfy a request for signatures. Check reuse separately from concurrent request sharing.

  In [explicit multi-target races](../evidence/s05/ETCHDNS-FORWARDING.md#s05-failure-001-and-s05-forward-002), measure peer scheduling separately from caching a failed answer. With `--forwarder-question-backoff`, a repeated question after SERVFAIL saved one send. When the sibling was silent, the delayed peer won after 55.5 ms. The pinned server sent to both peers at every step. Compare a confirmed post-send timeout, another question and another view. Check the client TTL separately. The pinned server returned 30 seconds for a peer TTL of zero. Both Rust modes preserved zero.

  For the delayed-failure schedule, start refresh while the answer is stale and eligible. Hold failure until eligibility expires. Record removal of the answer and its indexes, failure lifetime, peer work during the immediate repeat, and fresh recovery after backoff. The paired C# and Rust observations match the two-second failure lifetime and peer counts `[1, 1, 0, 1, 0]`. Keep the DO difference visible. [Paired stale-expiry comparison](../evidence/s05/FAILURE-CACHE-REVIEW.md#pinned-original-comparison) · [Cache publication at `023c40b`](../evidence/s05/resolver-expired-stale-cache-023c40b.json)

**Controls.** Keep the first reply and discard the next read's refreshed answer. Separately preserve both wire replies and change the recorded generation, expiry, retry deadline, source or peer trace. Reject each mismatch. Check the [unsigned worker trials](../evidence/s05/RESOLVER-STALE.md) and [signed replay](../evidence/s05/RESOLVER-SIGNED-STALE.md) separately. Report each backend's attempts, including retries, alongside the reference counts.

## Q043 · ECS cache scope selection

The [15-schedule replay](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#ecs-and-offline-replay-at-479c868a) used stock and observer builds from `b142287c`. Each ran 4,704 trials and recorded 32,448 replies. The observer also recorded 32,736 cache snapshots. Three process IDs overlapped frozen original controls, so the [conditional observer trial set](../evidence/s05/overlap-views/README.md) was repeated. Count only the replacement run for that schedule. Keep the [earlier 12 schedules](../evidence/s05/ECS-ROUTE-REPLAY-A7330B6F.md) and [signed forwarding controls](../evidence/s05/integrated-forwarder-a7330b6f/README.md) separate.

For `S05-ECS-001`, record the client reply, upstream requests, retained entries and actual selection separately. Two warm reads can both add zero upstream requests and still return different answers. The 12 native positions combine default, conditional and named forwarding with UDP, TCP, DoT and HTTP/2 DoH. The original core tests use forwarder zones for the conditional and named counterparts. The group tests exercise Advanced Forwarding separately.

**Validation work.** For `S05-ECS-VALIDATION-WORK`, repeat the [native UDP/ECS regression](../crates/tdns-resolver/tests/validation_reuse.rs#L283-L386) with `validation_reuse_entries` set to zero and eight. The test expects four and two child DNSKEY requests respectively across two views. Check the received leaf name and AD for checked and CD queries. Reconcile adapter attempts with the controlled peer log. Vary route, trust anchors, validation policy and setup generation separately. Repeat with signed overlap and expiry before extending the result to encrypted routes.

### Scope selection and expiry

| Schedule | Rust | Pinned Technitium |
|---|---|---|
| [Narrow first](../evidence/s05/exact-overlap-routes/README.md) or [broad first with both requests held](../evidence/s05/broad-first-routes/README.md) | Selected the narrow answer inside both scopes and the broad answer outside the narrow scope | Core retained both entries and selected the broad answer in both places |
| [Host query after two exact-source fills](../evidence/s05/exact-overlap-routes/README.md#exact-source-eligibility-and-fallback) | Fetched a covering answer and selected it on repeat while retaining both exact entries | Reused the shorter prefix without another request |
| [Broad entry expires first](../evidence/s05/broad-expiry-routes/README.md), stale serving off | Reused the live narrow entry without peer work and released the expired entry, index and byte charge | Retained the narrow record but fetched a global answer |
| [Covered socket with a shorter advertised source](../evidence/s05/short-source-routes/README.md) | Selected the live narrow answer in both schedules | Selected the broader entry when present and refetched global data otherwise |
| [Covered client during held refresh](../evidence/s05/expired-inside-source/README.md) | Served stale narrow data with TTL 30 and EDE 3, then selected fresh global data | Waited for fresh global data with TTL 90 |
| [Outside client during held refresh](../evidence/s05/expired-short-source/README.md) | Waited for fresh global data | Same |

The 1,170 exact-source and narrow-first trials and the 580 held broad-first trials covered all 12 positions, both client/ECS families, validation on and off, and both DO values. The [publication records](../evidence/s05/broad-first-routes/publication-order.json) distinguish arrivals from completed exchanges. With validation enabled, nine requests had arrived at the first reply and only eight had completed. The 850 ms held-refresh checks exercised RRset expiry. Signatures remained valid in the validating profiles.

### Source zero and configured prefix caps

| Input | Rust | Pinned Technitium |
|---|---|---|
| [Client source `/0` under a nonzero cap](../evidence/s05/source-zero-routes/README.md), followed by an ordinary prefix | Sent address-free `/0` upstream and selected the covering answer with a `/0` echo on the next source-zero read | Omitted upstream ECS on the first read and selected the unscoped answer without ECS on the warm read |
| [Configured zero cap](../evidence/s05/native-zero-coexistence/README.md), both answers live | Returned the covering answer for explicit full-source and source-zero clients and the unscoped answer for a client without ECS | Returned the unscoped answer for explicit source zero |
| [Inferred ECS](../evidence/s05/special-source-cap-routes/README.md) for the 14 source classes where disclosure differed | Suppressed ECS and reused the unscoped answer on a change of source | Sent ECS and returned a different scoped answer |
| [Explicit IPv4 `/32` capped to `/24` or IPv6 `/64` capped to `/56`](../evidence/s05/special-source-cap-routes/README.md#capped-replies-in-the-same-campaign) | Preserved the client source and reported scope (`/32` or `/128`) cold and warm | Echoed the cap cold, then the client source with the stored scope (`/24` or `/56`) warm |

The combined source and cap comparison covered 26 inferred classes and both explicit caps in 4,036 processes. Each implementation made 6,912 peer exchanges in the main trials. [Cumulative counts differed on 768 replies](../evidence/s05/special-source-cap-routes/comparison.json) because suppressing some prefixes offset the extra validation work on others. Check the client source, capped key, effective network and reported scope independently. In the zero-cap coexistence trials the unscoped and covering entries expired independently.

### Static views and peer ECS provenance

The [2,344-process source-zero comparison](../evidence/s05/source-zero-views/README.md) verified independent expiry across two static views at all 12 positions, with both client/ECS and upstream families and stale serving disabled. Each Rust view retained an exact-zero and a covering object on the same `/0` network. The original Advanced Forwarding groups each retained one private answer. The separate core controls retained unscoped and covering answers.

| Entry that expired in the first view | Rust | Pinned Technitium groups |
|---|---|---|
| Exact-zero | Reused the live covering answer without a refetch | Refetched the expired private answer |
| Covering | Selected the live exact-zero answer for source zero and refetched covering data for the ordinary prefix | Reused the live private answer throughout |

The [cache observations](../evidence/s05/source-zero-views/README.md#observed-selection-and-lifetime) cover 8,832 warm selections. All 768 observer profiles showed removal of the expired key, one index member and the exact byte charge. The other view stayed warm. The [timing and socket records](../evidence/s05/source-zero-views/lifecycle-witness.json) verify the expiry window and upstream family. The view primed first always held the short-lived entry.

The [alternating-view trials](../evidence/s05/short-source-views/README.md) and [absent-peer-ECS trials](../evidence/s05/absent-peer-ecs-views/README.md) held a refresh in one view while reading a live answer in the other. Both resolvers kept the answers separate. Rust sent only public prefixes and returned scope zero when the peer omitted ECS. It retained the absence separately from an explicit zero scope. Technitium groups omitted public ECS upstream and returned a private `/32` or `/128` host scope on warm reads.

The [2,320-process narrow-first comparison](../evidence/s05/overlap-views/README.md) varied which view was primed first and verified [actual IPv4 and IPv6 upstream sockets](../evidence/s05/overlap-views/upstream-sockets.json) independently of the client family. Across all 12 positions, Rust retained four scoped entries and verified 4,608 warm selections without crossing views or changing byte reservations. Technitium retained one private answer per group, so the second public scope never reached the peer in that group. Six of 768 original profiles exposed a private host scope on the first reply, all on TCP with validation off. Keep these separate from first-reply variations with validation on in the earlier trials.

### Signed denials and validation schedules

Q043 and Q044 share the [Ed25519 request checks](../evidence/s05/exact-overlap-routes/README.md#ad-follows-a-different-request-contract) for `S05-ECS-AD-REQUEST`. With validation on and CD clear, both resolvers returned signatures only when DO was set. The response AD flag differed.

| Client request on valid A data | Rust AD | Pinned Technitium AD |
|---|---|---|
| DO set, AD clear | Set cold and warm | Set cold and warm |
| DO and AD clear | Clear cold and warm | Set cold, clear warm |
| DO clear, AD set | Set warm | Clear warm |

The last form was exercised only on a warm answer. The separate [CD-to-checked trials](../evidence/s05/checked-ecs-routes/README.md) used DO set and IPv4 sockets with both ECS families. On a valid cold CD read Rust cleared AD and Technitium set it. Both authenticated valid checked reads and returned SERVFAIL on checked reads with altered signatures. Compare the diagnostics, cold ECS echo and timing of validation work separately.

For `S05-STALE-002` and `S05-ECS-001`, the [48-process UDP comparison](../evidence/s05/signed-zero-denial/README.md) and [288-process encrypted comparison](../evidence/s05/encrypted-zero-denial/README.md) exercised signed TTL-zero NXDOMAIN and NODATA. Rust returned SOA TTL 0 and removed overlapping broad state. Technitium returned TTL 30 and retained expired and negative state. Both refetched the covered answer and reused the disjoint one. With validation off, Rust preserved DO and the supplied proofs while Technitium omitted them.

The [IPv6 encrypted comparison](../evidence/s05/ipv6-encrypted-zero-denial/README.md) repeated both denials across default, conditional and named DoT and DoH/2 routes. Clients used IPv4 sockets and both ECS families. The 384 processes comprised 96 original IPv4 controls, 96 original IPv6 trials and 192 Rust stock and observer trials. The IPv4 controls matched 576 frozen replies. All 576 original IPv6 replies then matched those controls, including client TTLs. The [Rust comparison](../evidence/s05/ipv6-encrypted-zero-denial/comparison.json) recorded 1,536 Rust peer exchanges against 816 in Technitium. Physical IPv6 listeners and `::1` source binding, served proofs, competing routes and direct cache state were verified. This covers one view under the default session policy.

The [forwarding replay at `1618ca97`](../evidence/s05/integrated-forwarder-1618ca97/README.md) checked six signed DoT and DoH ECS schedules. It verified 512 signed replies, 256 observed selections and 16 scoped denial publications. Compare client-visible ECS, signatures, upstream DO and lifetime differences independently of the selection counts.

The [`8c282fed` replay](../evidence/s05/integrated-forwarder-8c282fed/README.md) repeated the [earlier signed schedules](../evidence/s05/integrated-forwarder-9a58c9bb/README.md#results) for overlap, exact sources and zero caps over DoT and DoH/2. Its 64 daemons produced 512 replies and 256 cache selections across two views and both address families. The separate [UDP denial comparison](../evidence/s05/integrated-forwarder-8c282fed/comparison.json) retained eight client ECS differences, eight upstream DO differences and two SOA TTL differences. Review them independently of the [16 cache publications](../evidence/s05/integrated-forwarder-8c282fed/cache.json).

The earlier six signed DoT and DoH/2 profiles at `68700e9` recorded 512 client replies across stock and instrumented Rust daemons and 256 cache selections. The [native zero-cap](../evidence/s05/resolver-ecs-cap-zero-native-68700e9-pair.json) and [unsolicited iterative ECS](../evidence/s05/resolver-iterative-unsolicited-ecs-native-68700e9-pair.json) pairs also ran again. The table links the six signed profiles for reproduction.

| Signed schedule | DoT | DoH/2 |
|---|---|---|
| Overlap and expiry | [DoT overlap](../evidence/s05/resolver-signed-ecs-dot-overlap-68700e9.json) | [DoH overlap](../evidence/s05/resolver-signed-ecs-doh-overlap-68700e9.json) |
| Exact source | [DoT exact](../evidence/s05/resolver-signed-ecs-dot-exact-68700e9.json) | [DoH exact](../evidence/s05/resolver-signed-ecs-doh-exact-68700e9.json) |
| Zero cap | [DoT zero cap](../evidence/s05/resolver-signed-ecs-dot-zero-cap-68700e9.json) | [DoH zero cap](../evidence/s05/resolver-signed-ecs-doh-zero-cap-68700e9.json) |

The [signed encrypted ECS matrix at `3db1b1a`](../evidence/s05/RESOLVER-SIGNED-ECS-3DB1B1A.md) covers signed overlap, expiry and exact-source selection on both forwarding transports. Use one stock and one observer build with `replay_signed_ecs_overlap.py --matrix` when repeating these four profiles. The [signed encrypted zero-cap comparison](../evidence/s05/RESOLVER-SIGNED-ECS-ZERO-CAP-5747C30.md) covers the two additional profiles with an explicit source-zero read after priming each view. Repeat them with `--matrix --schedule zero-cap`.

The [signed DoH family matrix](../evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md#signed-ecs-across-upstream-address-families) checks cold and warm cache selection for each pairing of IPv4/IPv6 ECS with IPv4/IPv6 upstream sockets. Both resolvers use one view in this schedule. The [algorithm-18 BIND comparison](../evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#algorithm-18-with-ecs-and-two-policy-views) repeats the same ECS query in ordinary and strict Rust views, in both population orders, and compares each response and ordered peer work with an isolated control. The [algorithm-19 MTL-NSD replay](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#native-dot-with-a-signed-parent-and-ecs) checks both ECS families, parent DS validation and warm peer silence on native DoT. A [three-publication test](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#parent-ds-changes-with-a-warm-resolver) compares an existing cache entry with a fresh process across short parent, child and failure lifetimes. The [KSK rollover](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#live-ksk-rollover) compares an uninterrupted resolver with a restart during dual-DS publication and checks both ECS families.

The [two-view signed replay](../evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md#signed-doh-overlap-and-exact-source-fallback) covers overlapping nonzero scopes, natural expiry and exact-source selection over DoT and DoH. The [pinned signed comparison](../evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md#pinned-technitium-signed-scope-comparison) measured the same client ECS queries using independent validating processes, including client echo, retained entries and peer work.

### Reproduction and negative controls

**S05.** The pinned [CacheZone.QueryRecords](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/CacheZone.cs#L390-L430) chooses the shortest eligible ECS prefix. [RFC 7871 §7.3.2](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3.2) requires the longest matching prefix for an eligible cached RRset. Keep the compatibility observation and the standards expectation separate; see the [source review](../evidence/s05/ECS-CACHE-REVIEW.md).

- `S05-ECS-001`. In isolated forwarding mode, use one query tuple and two controlled answers with distinct A data and TTLs. Populate overlapping /16 and /24 scopes in both orders, then query a client address covered by both. Record the exact client and upstream ECS source/scope fields, cache entries, answer, TTL and peer count. Repeat for a client covered only by /16, after /24 expiry, with a second policy view, and with IPv6 prefixes. Reject a /24 entry that is ineligible under RFC 7871 §7.3.1 even if its address matches. Compare pinned-server behavior and the Rust candidate separately with the RFC oracle.
- A broad-first normal resolver lookup can satisfy the later narrow-address query before that query reaches the peer. The [measured broad-first control](../evidence/s05/resolver-ecs-overlap-reverse-reference.json) records one retained /16 entry and peer counts `[1, 0, 0]`. Use direct priming or [hold both cold requests](../evidence/s05/broad-first-routes/README.md) until both reach the peer. Release and observe the broad entry before releasing the narrow reply. Verify both entries are live before testing selection.
- After a scoped entry passes its stale deadline, query from another covered ECS source while a live broader scope exists, then repeat with a no-ECS query on the same tuple. Verify the valid answer is reused and the expired scoped entry is removed from the cache, scope index and byte accounting. The [candidate regressions](../crates/tdns-resolver/src/pool/tests.rs) cover both cleanup paths.
- For `S05-ECS-001`, repeat with a client ECS source longer than the configured maximum and with source `/0`. Record the outgoing address and prefix, echoed upstream fields, client response prefix and reported scope, cache eligibility and warm peer count. Capture the pinned server under the same maximum before classifying a compatibility difference. Keep a `/0` entry caused by a `/0` query distinct from a genuinely broad response scope `/0`.

The configured zero-cap route has both a [native service regression](../crates/tdns-resolver/src/native/ecs_tests.rs)
and a [daemon route regression](../crates/tdnsd/tests/resolver_ecs_native.rs).
Both check the upstream `/0` packet, client ECS echo on cold and warm replies,
and zero peer requests on warm reuse. The [paired cache observer](../evidence/s05/RESOLVER-ECS-ZERO-BOUNDARIES.md#native-cache-publication-and-warm-selection)
also confirms an unscoped entry without client ECS and a covering `0.0.0.0/0`
entry with explicit ECS. The broader Q043 matrix and independent review remain open.

For the ineligible-entry control, configure a maximum source `/32`, prime a response with source `/24` and scope `/32`, and query source `/24`, `/25` and `/23`. Record the original direct-cache hit or miss and reported scope separately from the RFC exact-source rule. The original UDP client-wire rerun uses a positive peer observer; repeat it through the integrated Rust resolver. Preserve the upstream reported scope separately from the `/24` storage key in the Rust cache.

For the second-view control, also send identical public ECS from clients in two private forwarding views. Compare cold and warm response ECS scope, the upstream ECS option, each route and peer, and both retained cache entries. [RFC 7871 §7.3](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3) treats an upstream response without ECS as scope 0; a private view marker supplies no public scope. Record the pinned server's differing warm scope and require a separate reviewed deviation before candidate acceptance.

For `S05-ECS-001`, also test a controlled upstream REFUSED answer to an ECS query. [RFC 7871 §7.3](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3) requires one retry without ECS to distinguish refusal of the option from refusal of the name. Keep the same overall deadline, validate the first response's ECS echo before retrying, and preserve the original client ECS on a successful final reply. A malformed echo must not trigger the fallback. The [pinned-server capture](../evidence/s05/resolver-ecs-refused-reference.json) confirms one retry without ECS, a successful A answer and a warm cache hit for its synthetic input. The [Rust daemon test](../crates/tdnsd/tests/forwarding_config.rs) replays the frozen client packets and agrees on the retry and warm-hit sequence.

**Control.** Swap the selected answer while retaining the same scope and peer trace; require a mismatch. A cache entry list or source inspection alone cannot stand in for the measured DNS reply. Do not copy the candidate output into the reference expectation.

### Unsolicited ECS and private sources

For `S05-ECS-001`, send a peer response carrying ECS to a native query without
ECS. [RFC 7871 §7.2.1](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.2.1)
forbids that response option. Compare first and second client answers,
response ECS, outbound peer ECS and peer counts before permitting a global
cache hit. The [pinned UDP capture](../evidence/s05/resolver-ecs-unsolicited-reference.json)
and [TCP](../evidence/s05/resolver-ecs-unsolicited-tcp-reference.json) and
[DoT](../evidence/s05/resolver-ecs-unsolicited-dot-reference.json) captures
accepted the scoped A, served it warm to another client and retained it in a
direct cache lookup without ECS metadata. The
[mixed-peer](../evidence/s05/resolver-ecs-unsolicited-multi-reference.json)
and [all-invalid](../evidence/s05/resolver-ecs-unsolicited-multi-all-invalid-reference.json)
two-target UDP captures also returned the first unsolicited scoped A before
the second target replied, then served it warm with no further peer work;
their direct core cache lookups had no entry. The
[Rust guard](../evidence/s05/NATIVE-ECS-BOUNDARY.md#unsolicited-peer-ecs-while-native-ecs-is-disabled)
rejects it on native UDP/TCP, explicit DoT and two-target UDP routes; review
this security deviation. The paired [original iterative capture](../evidence/s05/resolver-iterative-unsolicited-ecs-reference.json)
and candidate [iterative replay](../evidence/s05/NATIVE-ECS-BOUNDARY.md#native-iterative-unsolicited-ecs-control)
confirm the same security difference with validation off and on. They do not
establish native opt-in ECS parity or complete Q043 adjudication.

The [source-bound private-source capture](../evidence/s05/RESOLVER-ECS-PRIVATE.md)
measured an ECS-enabled original UDP forwarder: loopback clients with no ECS
sent none upstream, explicit private `10.77.88.0/24` sent none upstream and
lost client ECS on the warm reply, while a TEST-NET socket originated `/24`
upstream ECS. The native opt-in UDP/TCP path now suppresses private sources,
keeps scope-zero ECS on both explicit-private client replies and suppresses
inferred TEST-NET ECS. The last two are intentional differences requiring
individual adjudication. The [Rust UDP replay at `1b0fdb1`](../evidence/s05/resolver-ecs-private-daemon-candidate.json)
recorded one peer request per cold read and zero per warm read in all three
scenarios. Those runs lacked a cache observer. An earlier namespace check
failed before any DNS traffic.

The [cache replay at `67341aa`](../evidence/s05/RESOLVER-ECS-PRIVATE-CACHE-OBSERVATION.md#source-bound-replay-at-67341aa)
repeated the three scenarios twice on each of the stock and instrumented
daemons. All six observed publications had one exact entry, an empty scope
index and no client-source or upstream ECS prefix. Both differences persisted.
These observations cover one UDP route and generation with validation disabled.

The private-source trials covered default, conditional and named forwarding with validation off and on. Each suite ran twice on the stock daemon and twice with a cache observer.

| Suite | Route/source cases per run | Routes |
|---|---:|---|
| [Initial checks](../evidence/s05/private-routes/README.md) | 92 | Default and conditional UDP, conditional and named DoT and DoH/2 |
| [Additional routes](../evidence/s05/private-additional-routes/README.md) | 46 | Default DoT and DoH/2, named UDP |
| [TCP](../evidence/s05/private-tcp-routes/README.md) | 42 | Default, conditional and named TCP |

The tested private prefixes stayed off the upstream queries. Explicit private client prefixes returned with scope zero. Keep the public-prefix controls, including the unsigned IPv6 control, when repeating these checks.

The [iterative cache and startup controls](../evidence/s05/iterative-cache-boundary/README.md) establish which routes can participate. Iterative defaults and DNSCrypt routes reject ECS before readiness. Conditional and named iterative targets reject the route shape even with ECS disabled. Across 48 iterative daemons with local authority controls, the two observer runs recorded 96 snapshots. Valid answers populated unscoped entries. An unsolicited scoped reply left one failure and no answer entry. After failure expiry, the retry rejected the scoped reply again. These snapshots cover the resolver pool only.

### Alias and reporting checks

The [paired CNAME replay](../evidence/s05/resolver-cname-negative-native-corrected-pair.json)
covers terminal NXDOMAIN and NODATA at `6f5f34f`. The pinned server returned
SOA TTL 60 and cached the denial with TTL 45. Rust returned SOA TTL 45.
The [later cache observations](../evidence/s05/cache-state/cname_negative.json)
show that Rust cached one combined scoped answer with TTL 45 and selected it
on the warm read in both modes. Review the extra cold alias query and SOA TTL
under `S05-CNAME-NEGATIVE-SOA-TTL`. Separate alias and terminal cache entries,
signed validation and broader ECS combinations remain open.

The [pinned-original reporting capture](../evidence/s05/RESOLVER-ECS-REPORTING.md)
measured the file query log, `StatsManager` lifetime counters and direct cache
record metadata for that unsolicited-ECS case. The second client incremented
the cached counter, while neither its query-log line nor the cached A record
exposed ECS. Repeat this path in S08 for valid and rejected ECS, and for Q027
stale and Q040 negative replies: compare client attribution, recursive/cached
and error counters, log redaction and bounded rejection diagnostics. Exercise
resolver and main logs for application closest-delegation failures, and distinguish
accepted, stored, exported and omitted query-log rows when a SQL provider or
optional exporter saturates. Exercise trusted full-prefix ECS source-address
override with QPM sampling across a limit transition, observing effective
client attribution, main-log transition and subsequent query admission. In S09,
compare the authenticated cache-list, lifetime and time-window dashboard
statistics, application query logs, file-log list/download and CSV export
through the actual management API. Compare the separate DNS Client diagnostic `resolve` output and its `rawResponses` under an explicit ECS query with import disabled. Check a configured query-log provider and
the optional first-party exporter, including EDE with EDNS logging on and off, separately; those outputs remain unmeasured.

### Remaining Q043 checks

- Repeat held broad-first publication and signed negative transitions across views. Vary source-zero publication order and the expiring view independently. Mix address families and validation states, then change the configuration during service and check the selected view and route generation.
- Extend the shorter-source, expiry and CD-to-checked schedules to IPv6 upstream sockets. Vary trusted proxy attribution, remaining source and cap combinations, RRsets and stale policies. Check signature expiry separately from RRset expiry.
- For the AD request comparison, add cold AD-set requests, CD, invalid proofs and other RRsets. Review client echo, disclosure, AD/CD/DO, proof visibility and answer selection independently in the [adjudication queue](../evidence/s05/COMPATIBILITY-ADJUDICATION.md).
- Use the [shared evidence review](../evidence/s05/EVIDENCE-SYNERGIES.md) to plan matched validation-work and load measurements. Structural coverage, independent decisions and integrated S05/S06 acceptance remain open.

## Q028 · Origin of blocked answers

**S08.** Use [Pi-hole's CNAME diagnostics](https://docs.pi-hole.net/database/query-database/) as a prompt. Trace [classification](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/DnsDatagram.cs#L917-L968), [CNAME handling and response tags](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L4774-L4859) and [counter updates](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/StatsManager.cs#L2195-L2218).

- `S08-ORIGIN-001`. Return `0.0.0.0` first from a local policy and separately from a controlled peer. Repeat with `::`, then compare ordinary NXDOMAIN with NXDOMAIN carrying a blocked EDE. With stale and prefetch off, compare cold, warm and post-expiry queries. Record flags, TTL, cache status, peer counts, response tags and separate blocked, recursive and cached counter deltas.
- `S08-ORIGIN-002`. Serve a complete `alias.lab.example.com` → `middle.lab.example.com` → `end.lab.example.com` chain with a normal terminal A. Block only the final target locally, then allow the middle name as a control. Compare the ordered chain, original query name, triggering target, visible reports and peer calls. A blocked tag alone cannot prove zero upstream work. Observe statistics consumption before reading counters. A missing event leaves the affected delta unverified.

**Control.** Exchange cold and warm origin labels or remove a recursive increment while retaining the total blocked count. Reject both.


**Planned S08 extensions.** Use the [FTL 6.9.1 source/API observations](Technitium-Rust-Source-Audit.md#pi-hole-stable-release-supplement--20-december-2026) as design inputs for `S08-ORIGIN-001/002`. Repeat each origin with two clients sharing work, duplicate requests and warm CNAME chains. Count each client outcome separately while recording shared peer work; preserve the triggering name, list and EDE through cache reuse. For history, use stable query IDs, declared page/byte limits and new queries inserted between pages. Check missing and duplicate rows, expiry and restart without assuming that query-history persistence implies DNS-answer persistence.

Apply privacy before event persistence and inspect stored fields as well as API results. Vary event, domain and client cardinality budgets independently from the response cache. When telemetry is full, require bounded loss accounting, working local DNS and capacity recovery. Extend the S08 logging decision review for redaction and retention. Mutate a per-client count, reveal a redacted CNAME target or exceed a declared page limit in disposable results and require rejection. These checks are planned; no Pi-hole or Rust runtime result is claimed here.

## Performance and release replay

The [development diagnostic reports](../tools/perf/README.md) summarize the
existing `S05-DOT-REUSE` and `S05-FORWARD-002` cold/warm DoT workload with raw
samples, run identities and peer work. CI also exercises admission, recovery and mixed UDP batches. For timed warm hits, verify the positive and NXDOMAIN answers separately and require a measured zero upstream-query delta in each row. The [loopback diagnostic](../evidence/s15/WARM-CACHE-PEER.md) covers 100 reads per row. S15 also requires packet verification, a matched reference comparison and the load and recovery measurements below.

Use [Q042](Technitium-Rust-Authority-Checks.md#q042-socket-performance-and-optional-acceleration) to compare transport candidates. Preserve the S05 workload as a regression check. Separate cost per client answer from cost per upstream transaction, including the [reviewed DNSSEC request-count differences](https://github.com/arthurianresolve/technitiumdns-rs/blob/f30240f8ffd3cce43a5946f702f56dcb3a94e092/evidence/s05/EXIT.md#L106-L117).

At S05 record operating limits and repeat Q025–Q027 at S15 using the [benchmark protocol](Technitium-Rust-Architecture.md#7-independent-quality-and-release-checks). Separate baseline, saturation and recovery windows. Compare a fixed number of identical questions with the same number of distinct names, then mix in cached and local queries. Record active, queued and waiting peaks, peer attempts, errors, loss, tail latency, memory high-water mark and time to return to the agreed baseline. Include zero-load cleanup and a successful post-load lookup.

Measure allocation count and bytes per completed query separately for warm hits, policy decisions and misses. Report totals and rejected requests alongside the denominator. Profile each build separately from timing runs. Record allocator, runtime and sampling method. Compare like measurements within a runtime and use process-level metrics across runtimes. Set limits and recovery windows before testing. Keep missing measurements visible.
