# DNS policy and resolver verification

**Revision 0.23 · Q021–Q028, Q043–Q045** · See the [register](Technitium-Rust-Behaviour-Questions.tsv) for first-gate status and the linked reviews for limits.
[Slice gates](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) · [Behaviour questions](Technitium-Rust-Behaviour-Questions.tsv) · [Decision scope](Technitium-Rust-Decision-Scope.tsv)

The register assigns 22 cases to Q021–Q028 and Q043, including failure caching (`S05-FAILURE-001`) under Q027. This guide also covers [minimized NS negatives](#s05-minimized-ns-negative-results) under Q044 and [wildcard UDP](#q045--wildcard-udp-destination-identity) under Q045. Live eviction (`S05-CACHE-ADMISSION-001`) and maintenance (`S05-CACHE-MAINTENANCE-001`) are additional resolver checks. Compare each case with the pinned server where an equivalent control exists.

The [S05 handoff](Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) tracks the integrated daemon at `68700e9` and the recovery replay at `b270ae2`. Each observation applies to its recorded build and schedule.

The [S06 review](../evidence/s06/EXIT.md) records the native reruns for [Q024](../evidence/s06/EXIT.md#single-edits) and [Q025](../evidence/s06/EXIT.md#q025-admission). For S06 repeat Q021 alongside [bounded name decoding](Technitium-Rust-Authority-Checks.md#q036-bounded-wire-decoding). Retain separate evidence for serialization size and decoding work. Repeat Q024 and Q025 during [zone publication](Technitium-Rust-Authority-Checks.md#q034-zone-publication). Include the native answer while a distinct miss consumes the last worker.

For the optional transport, run the [separate DNSCrypt cases](Technitium-Rust-DNSCrypt.md#verification-plan). Review [signed Q021 and Q033, Q031 source binding and overload results](../evidence/dnscrypt/REVIEW.md). Repeat the namespace controls on any change to source handling and retain a separate matched-load S15 run.

The [cache and authority-integrated follow-up](../evidence/s05/cache-state/README.md)
records the new native cache assertions, UDP port-reuse trials and signed A/AAAA
stale replay alongside local authority. Each result retains its tested scope.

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

`S03-UDP-DEST-001`. Two pinned-original and two Rust runs per binding compared reordered UDP replies. Replies preserved the queried endpoint on wildcard IPv4, concrete IPv4 and IPv6 loopback. For a link-local IPv6 destination the original observed the address without its scope, logged a source socket bind failure and sent from loopback on an ephemeral port. Rust preserved the interface scope and listening port. Q045 remains open for independent review of this difference. [Runtime comparison](../evidence/s03/WILDCARD-UDP.md)

The [follow-up](../evidence/s03/FOLLOWUP-2026-12-22.md) repeated the 12 replies per implementation and checked destination counts with a C# controller and a separate Rust ingress probe. These development-only counters measure handler calls. The daemon comparison uses listener policy to verify the Rust request context. Neither daemon exposes production destination statistics. See the [UDP decision inventory](../evidence/s03/UDP-DEST-SITE-INVENTORY.md) for the limits of the compiled observations.

The [Rust revalidation](../evidence/S00-S04-REVALIDATION.md#s03-transport) repeated all five handler counts in two runs. Socket checks covered scoped IPv6 replies, port collisions and rebinding. The [D04 and D10 controls](../evidence/s03/current/README.md#additional-boundary-cases) simulated syscall results. The [D07 control](../evidence/s03/current/pktinfo.json) replaced the received IPv4 destination `127.0.0.1` with `0.0.0.0` in packet metadata. Both builds returned `REFUSED` for loopback and sent no reply for the simulated unspecified address. [Slot `106.0`](../evidence/s03/current/ledger.json) still lacks proof that the skipped IPv6 operand stays fixed on the IPv4 path. Q045 requires separate review of the observed link-local difference.

## Q022 · Partial list refresh

**S04.** Exercise the [core refresh](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/BlockListZoneManager.cs#L606-L678) and [Advanced Blocking refresh](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L1210-L1319) separately. Use the distinctions in [Pi-hole list status](https://docs.pi-hole.net/database/domain-database/) and [AdGuard Home update tests](https://github.com/AdguardTeam/AdGuardHome/blob/16b274dc17dddf2219cfb8bf20f5e2be68cc006e/internal/filtering/filter_internal_test.go#L54-L142).

- `S04-LISTS-001`. Give feeds A and B unique names and a shared marker. Change A while B returns 304, identical bytes with 200, or an error. Repeat an unavailable B with no prior file. Check each file digest, check time, modification time, parsed entries and active answers before refresh, after publication and after restart.
- `S04-LISTS-002`. Serve empty, wholly invalid and partially valid 200 responses independently. Include a plain domain, a hosts entry, an Adblock exception and a rule with a modifier. Record accepted and ignored examples, duplicate handling, and decisions for the name and a child. Compare [core parsing](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/BlockListZoneManager.cs#L370-L414) with [app parsing](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L1612-L1684). Keep transport success, parser acceptance and publication separate.

**Controls.** Remove B's attribution while A still blocks the shared marker. Separately change the original to retain B after an empty or invalid 200. Reject both changes. For each backend check the original digest, modification time and B membership before applying the [reviewed Rust retention rule](../evidence/s04/REVIEW-02.md#q022-retention). Carry [Q022-CHECK-TIME](../evidence/s04/REVIEW-02.md#q022-check-time) separately. An HTTP request or file modification time cannot establish an internal check timestamp.

**Rust feed diagnostics.** The [`9e1a641` candidate](../evidence/s04/FEED-STATUS-CANDIDATE.md) tracks fetch attempts separately from confirmed publication. When directory sync fails, it reports pending sync and withholds the publication time. The [daemon runs](../evidence/s04/feed-status/daemon.json) recorded twelve HTTP exchanges across four processes. Feed A retained its second publication on 304. Feed B retained its first through 503 and a comment-only response. Restart restored both publication times and digests with no fetch attempt recorded during the observation window. The [release decision trials](../evidence/S00-S04-REVALIDATION.md#s04-policy) leave the byte-limit guard open. Original per-feed clock parity and independent review of `S04-FEED-STATUS` remain outstanding.

**Planned S09 integration rerun of Q022.** The [Pi-hole release supplement](Technitium-Rust-Source-Audit.md#pi-hole-stable-release-supplement--20-december-2026) motivates extending `S04-LISTS-001` when administration can change feeds. Hold a download open, then independently change its URL, enabled state or group assignment, remove it, or start a second refresh. Reconcile publication with the active configuration identity; preserve newer edits and last-valid rules after restart. Observe last fetch attempt separately from last successful publication. These are future integration cases; the reviewed S04 result remains scoped to its recorded build.

**Additional control.** In a copied publication result, restore a removed feed or apply old group membership after a newer edit. Require rejection even if another feed produces the same DNS answer.

## Q023 · Explain the filtering decision

**S04, repeat in S08.** Compare [core reports](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/BlockListZoneManager.cs#L860-L892) with [group and rule reports](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L578-L632). Adapt [AdGuard Home's client and type selection](https://github.com/AdguardTeam/AdGuardHome/blob/16b274dc17dddf2219cfb8bf20f5e2be68cc006e/internal/filtering/http.go#L506-L595) and [TelltaleDNS's comparison with the serving path](https://github.com/paimonsoror/telltaledns/blob/590beb273a19640bc174c5bf62c67bba3ee881f9/crates/telltale/src/explain/tests.rs#L195-L252).

- `S04-EXPLAIN-001`. Block one name through two feeds, remove just one source and repeat with a warm cache. Check the decision, matching sources and number of answers or extended DNS errors (EDE) independently.
- `S04-EXPLAIN-002`. Hold the blocked address fixed while varying group, explicit domain, list, regex and an allow exception. Compare A with and without EDNS and a separate TXT query. Toggle reporting. Record the winning rule, group and route internally and compare actual disclosure on the wire and in redacted S08 output.

**Control.** Swap source labels while retaining the same answer. Fail attribution. Keep diagnostic traces test-only and use synthetic list URLs.

## Q024 · Configuration impact

**S04 comparison, optional S09 preview.** Follow [group selection](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedBlockingApp/App.cs#L283-L355) and [forwarding decisions](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedForwardingApp/App.cs#L173-L214). Adapt the [TelltaleDNS route and no-change checks](https://github.com/paimonsoror/telltaledns/blob/590beb273a19640bc174c5bf62c67bba3ee881f9/crates/telltale/src/simulate/tests.rs#L355-L390).

- `S04-IMPACT-001`. Replay a fixed synthetic corpus under the same snapshot twice. Include overlapping groups, local records and a forwarding rule. Require no changes. Mark entries with missing client or listener context unknown and report their count.
- `S04-IMPACT-002`. Change one list exception, route or local answer per variant. Compare before and after decisions per query and group. Count newly allowed, newly blocked, route changes, answer changes, unchanged and unknown. Report overlapping changes as flags and count each changed query once. Include a route change with equal answer bytes. Verify affected and unaffected groups through isolated execution. Repeat local answers in S06.

**Control.** Suppress a route change with equal answers. Require a mismatch. The mandatory test compares two configurations using the test harness. If an operator preview is built, evaluate immutable snapshots offline without upstream traffic, live cache access or publication. Compare its predictions with those independent runs. Missing data stays unknown. Do not predict latency, DNSSEC results or future traffic. Deferring the preview leaves the existing v15 contract intact.

If S08/S09 adds an operator query diagnosis, use [Numa's presentation](https://github.com/razvandimescu/numa/blob/1b4e36783d644c97bc883cb0b8da0be3d04a9ad0/src/api.rs#L413-L505) as a reference. Report the actual dispatcher decision with the query type, client and listener context. Verify route attribution with `S04-IMPACT-002` and cache and answer origin with `S08-ORIGIN-001`. Make live upstream probes explicit.

## Q025 · Admission under load

**S05, repeat local answers in S06.** Use [Technitium's queue and task map](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5000-L5025). Adapt [Numa's admission tests](https://github.com/razvandimescu/numa/blob/1b4e36783d644c97bc883cb0b8da0be3d04a9ad0/src/ctx.rs#L4194-L4286) with Technitium's policy views.

- `S05-ADMISSION-001`. Hold a cold miss at a controlled peer with a small, declared work limit. Join an eligible same-view request on another transport. Repeat with a different view and a distinct name. Record map entries, active and queued work, waiting clients, peer calls and each outcome. Check independent bounds for workers and waiters. Confirm that rejected work leaves no orphaned entry. Capture the reference's actual saturation point and response, including possible silence.
- `S05-ADMISSION-002`. At the limit, request a warm answer and local data. Release the peer, observe cleanup, then retry a previously excluded miss. Repeat with cancellation. Use a deterministic capacity barrier in the adapter test and observe actual queue occupancy in the integrated run.
- `S05-CACHE-ADMISSION-001`. Fill the explicit-peer answer cache with live entries in distinct views and scopes. Admit a new answer at both entry and byte limits, reject an answer larger than the whole byte budget, and confirm the evicted name reaches the controlled peer again. Check expiry, stale reclamation, ECS selection and accounting. The [original admission capture](../evidence/s05/CACHE-ADMISSION-REVIEW.md#pinned-full-live-cache-comparison) retained both live names at a one-entry limit. The default Rust FIFO policy evicts the older name on admission. With `--forwarder-cache-sieve`, vary fresh hits and scan pressure under the same budgets. The [64-entry trial](../evidence/s05/ETCHDNS-FORWARDING.md#s05-cache-admission-001) measured 736 repeat hot queries with FIFO and zero with SIEVE. Measure eviction time under the cache lock when every entry has been visited. Test the [Rust byte budget](../evidence/s05/CACHE-ADMISSION-REVIEW.md#byte-budget-boundary) separately.
- `S05-CACHE-MAINTENANCE-001`. Replay [the six-query schedule](../evidence/s05/CACHE-ADMISSION-REVIEW.md#pinned-maintenance-phase-follow-up) with explicit maintenance on the original after query four. Both runs returned the same A answers and peer counts `[1, 0, 1, 0, 0, 1]`. The original removed the older name during maintenance. The Rust daemon test did not observe occupancy. Keep the eviction timing difference under review. The separate [native pressure trials](../evidence/s05/DOQ-REUSE-AND-CACHE-PRESSURE.md#s05-cache-maintenance-001) cover entry and byte limits, expired victims and FIFO fallback. Check expired entries at positions 16 and 17, ordered deadlines, multiple victims and unexpired stale windows. Reconcile retained bytes and ECS indexes with the next lookup. The [mixed-TTL replay](../evidence/s15/doq-cache-qualification/README.md#mixed-ttl-native-cache-pressure) measures the additional peer work under pressure.


**Control.** Keep client replies unchanged and leave one occupied slot after cleanup. Require detection before the recovery run. A test double cannot establish reference overload behaviour.

## Q026 · Client deadlines on a shared lookup

**S05.** Compare [per-client waits](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5026-L5092) and [worker cleanup](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5280-L5283). Adapt [TelltaleDNS's late waiter scenarios](https://github.com/paimonsoror/telltaledns/blob/590beb273a19640bc174c5bf62c67bba3ee881f9/crates/telltale/src/pipeline_flight_tests.rs#L324-L405) without prescribing retry counts.

- `S05-SHARING-001`. Admit client A, then B for the same eligible lookup. Give them different IDs. Release the peer after A's deadline and before B's. Repeat with stale data available. Check the original deadlines, observed replies, retry attempts and the point at which the worker finishes. For [explicit multi-target forwarding](../evidence/s05/ETCHDNS-FORWARDING.md#s05-sharing-001), vary the spelling of an unsigned A question. Same-address callers shared one request per peer. Different addresses produced two. Verify each caller’s original spelling and ID on timeout, success and warm reuse.
- `S05-SHARING-002`. In separate variants disconnect A, cancel B, then let all clients expire. Distinguish client disconnect from observed server cancellation. Check that one caller leaving does not discard work still required by another. After completion inspect the map and issue a new uncached request with its full budget.

**Control.** Exchange client IDs or restart B's timeout at A's expiry. Both must fail even if the answer data matches.

## S05 minimized NS negative results

- `S05-NEG-MINIMIZED-001` (Q044). Preserve same-owner, same-class NS NXDOMAIN for the original question during QNAME minimization. Keep NS NODATA, different owners and different classes distinct. Cover both recursor negative-result variants, valid and invalid signatures and denials, validation off/on, cold/warm reads, CD, checked after CD and DO clear. Require a terminal NS lookup without a terminal A lookup, retained SOA/proofs and bounded warm peer work. The [original failure and fix](../evidence/s05/RESOLVER-MINIMIZED-NXDOMAIN.md) were checked again at `68700e9`. The [pre-fix daemon](../evidence/s05/resolver-iterative-nxdomain-before-eca6ffa-peer-68700e9.json) reproduced SERVFAIL. The [first run](../evidence/s05/resolver-iterative-nxdomain-68700e9-a.json) and [repeat](../evidence/s05/resolver-iterative-nxdomain-68700e9-b.json) passed 36 scenarios each, with 360 replies in total. Functional evidence grants no MC/DC credit.

## Q027 · Stale answer followed by recovery

**S05.** Adapt [Unbound's delayed reply sequence](https://github.com/NLnetLabs/unbound/blob/bb1fdb1c50bdfda3c5f75d1c57dbf6225e7061f9/testdata/serve_expired_client_timeout.rpl#L83-L130). Compare [short waits](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5026-L5057), [early failure](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5188-L5198) and [expiry reset and EDE](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L1042-L1066).

- `S05-STALE-001`. Disable prefetch, prime `age.lab.example.com` with `192.0.2.1`, then expire the entry inside the stale window. Hold a fresh `192.0.2.2` reply until after the first stale response while the worker remains active. Release it and observe completion. Query again before the fresh TTL expires. Record both answers, TTL, EDE, validation status, cache generation and peer count.
- `S05-CACHE-ADMISSION-002`. When an authoritative NoError or SOA-backed NXDOMAIN supersedes a stale answer but cannot be retained, require the [explicit-peer resolver](../crates/tdns-resolver/src/lib.rs) to invalidate the affected cached scope. Replay both a response above the Rust byte budget and a TTL-zero positive answer through a controlled peer; check the delivered reply, cache count and next peer request. Also retain a disjoint live ECS scope after a TTL-zero scoped refresh and prove its warm reply sent no peer request. The [pinned unscoped](../evidence/s05/CACHE-ADMISSION-REVIEW.md#pinned-ttl-zero-stale-refresh) and [two-scope](../evidence/s05/CACHE-ADMISSION-REVIEW.md#pinned-disjoint-ecs-ttl-zero-refresh) captures expose client TTL and internal stale-state differences; the pinned cache path has no matched Rust byte-budget setting. See the [candidate regression review](../evidence/s05/CACHE-ADMISSION-REVIEW.md#successful-refresh-that-cannot-be-retained).
- `S05-STALE-002`. Restore and vary early success, early failure, absence of stale data and expiry beyond the stale limit. Compare effective expiry before and after each run. Reuse the validation controls from `S05-VALIDATION`. Keep the wait threshold, stale lifetime and client TTL distinct. When failure arrives while the entry is eligible, observe its retained retry and repeat with each deadline expiring first. Check that fresh replacement clears the retry. Stock and instrumented Rust daemons covered both deadline orders at `b270ae2`. The original stale-referral capture ends before recovery. [Stale-referral review](../evidence/s05/RESOLVER-STALE-REFERRAL.md#offline-recovery-check-at-9f3b9e2) · [Rust recovery record](../evidence/s05/resolver-stale-referral-recovery-b270ae2.json). The [unsigned TTL-zero replays](../evidence/s05/RESOLVER-STALE-ZERO-DENIAL.md#integrated-replay-at-68700e9) verified covering /16 removal and disjoint /24 retention. The [signed scoped UDP comparison](../evidence/s05/signed-zero-denial/README.md) repeats both denial types, ECS families and validation settings with direct cache observations; other routes and compatibility review remain open.

- `S05-POS-EDE-ADMISSION`. Compare a positive A answer with no EDE, a valid EDE and a one-byte EDE. Check cold and warm RCODE, diagnostic bytes, TTL, cache class and peer counts against the [paired observations](../evidence/s05/RESOLVER-POSITIVE-EDE.md). Keep the malformed diagnostic difference visible.
- `S05-STALE-SCOPE-BROAD`. Prime overlapping /16 and /24 answers plus a disjoint control. Return a covering TTL-zero answer during refresh. Compare retained scopes and the next covered and disjoint reads, including whether the peer receives a query.
- `S05-STALE-ZERO-DENIAL`. Repeat with [TTL-zero NXDOMAIN and NODATA](../evidence/s05/RESOLVER-STALE-ZERO-DENIAL.md). Record client SOA TTL, outbound DO, ECS prefixes, retained state and peer counts separately. A matching answer sequence cannot establish cache occupancy.

- `S05-FAILURE-001`. With a controlled peer, let a cold lookup fail, repeat the same route/question/checking mode before and after its failure-cache deadline, and ask a different name and an unchecked DNSSEC query. Record client RCODE/EDE, peer attempts, in-flight work, retained failure count, recovery and behavior when a stale answer exists. Bound failure storage separately from live answers. The [failure-cache review](../evidence/s05/FAILURE-CACHE-REVIEW.md) records paired cold SERVFAIL, cold timeout, EDNS-timeout recovery and concurrent DO=0/DO=1 plain-retry trials. Compare the original's coalesced lookup with Rust's separate proof-aware flights, then recheck the plain retry and EDE during integrated replay. Assess [RFC 9520 §3.2](https://www.rfc-editor.org/rfc/rfc9520.html#section-3.2) separately.

The [sequential plain-retry runs](../evidence/s05/plain-retry-cache/README.md) for `S05-FAILURE-001` varied only client DO. After the first EDNS query timed out, both servers obtained the same unsigned A record on a plain retry. With DO=0, neither contacted the peer on the next read. With DO=1, Technitium cleared response DO and served the cached answer. Rust preserved DO and sent two more peer queries. [Eight cache snapshots](../evidence/s05/plain-retry-cache/observer.json) show that the plain entry remained live but could not satisfy a request for signatures. Check reuse separately from concurrent request sharing.

  In [explicit multi-target races](../evidence/s05/ETCHDNS-FORWARDING.md#s05-failure-001-and-s05-forward-002), measure peer scheduling separately from caching a failed answer. With `--forwarder-question-backoff`, a repeated question after SERVFAIL saved one send. When the sibling was silent, the delayed peer won after 55.5 ms. The pinned server sent to both peers at every step. Compare a confirmed post-send timeout, another question and another view. Check the client TTL separately. The pinned server returned 30 seconds for a peer TTL of zero. Both Rust modes preserved zero.

  For the delayed-failure schedule, start refresh while the answer is stale and eligible. Hold failure until eligibility expires. Record removal of the answer and its indexes, failure lifetime, peer work during the immediate repeat, and fresh recovery after backoff. The paired C# and Rust observations match the two-second failure lifetime and peer counts `[1, 1, 0, 1, 0]`. Keep the DO difference visible. [Paired stale-expiry comparison](../evidence/s05/FAILURE-CACHE-REVIEW.md#pinned-original-comparison) · [Cache publication at `023c40b`](../evidence/s05/resolver-expired-stale-cache-023c40b.json)

**Controls.** Keep the first reply and discard the next read's refreshed answer. Separately preserve both wire replies and change the recorded generation, expiry, retry deadline, source or peer trace. Reject each mismatch. Check the [unsigned worker trials](../evidence/s05/RESOLVER-STALE.md) and [signed replay](../evidence/s05/RESOLVER-SIGNED-STALE.md) separately. Report each backend's attempts, including retries, alongside the reference counts.

## Q043 · ECS cache scope selection

For `S05-ECS-001`, compare the answer, client ECS fields, upstream traffic and selected cache entry independently. A warm read with zero peer queries can still return a different answer. The 12 native forwarding positions combine UDP, TCP, DoT and DoH/2 with default, conditional and named forwarding.

| Schedule | Rust | Pinned Technitium |
|---|---|---|
| Broad entry expires while the narrow answer remains live, stale service off | Reused the narrow answer and reclaimed the broad entry | Retained the narrow record but fetched a global answer |
| Client sends source zero, then an ordinary prefix primes a covering entry | Sent address-free `/0` upstream and returned the covering answer with ECS on a warm source-zero read | Omitted ECS upstream on the first request and returned the unscoped answer without ECS on the warm source-zero read |
| Covered client during a held refresh in one view | Served stale narrow data with EDE 3 | Waited for fresh global data |
| Alternating static views during refresh | Preserved the sibling view and returned public scope | Preserved the sibling view and exposed a private host scope on warm replies |
| Inferred ECS on 14 tested special-source classes | Suppressed ECS and reused unscoped `.84` | Emitted ECS and returned distinct scoped `.85` for the third client |
| IPv6 client /64 capped to /56, reported scope /128 | Preserved /64 and /128 cold and warm | Returned /56 and /128 cold, then /64 and /56 warm |

### Scope selection and expiry

The [two-view public-overlap campaign](../evidence/s05/overlap-views/README.md)
qualifies 2,320 processes at all 12 positions, both client/ECS and upstream
socket families, validation settings, DO forms and either view primed first.
Direct selection keeps four native entries separate with stable charges.
Original groups retain two private host answers and omit public ECS; six
first replies expose the private host scope with validation disabled.
Physical listener/source witnesses qualify IPv6 upstreams independently of
client families. The later denial and source-zero lifecycle extensions below
supply their stated IPv6 and view checks. Held broad-first overlap across
views and remaining Q043 combinations stay open.


The [held broad-first campaign](../evidence/s05/broad-first-routes/README.md) adds 580 processes at all 12 native positions with both client/ECS families, validation modes and DO-set/DO-clear forms. Four original controls reproduce 12 frozen client and eight ordered peer exchanges. Both cold requests arrive before either reply is released; broad state is observed before narrow release. Direct snapshots and packet-free ordering witnesses qualify the remaining DO-clear reverse-insertion route evidence. The two-view extension above supplies narrow-first overlap; held broad-first across views and remaining Q043 source combinations stay open.


The [exact/overlap query-form campaign](../evidence/s05/exact-overlap-routes/README.md) qualifies 1,170 processes across all 12 native positions, both client/ECS families and validation settings, with DO-set/DO-clear forms and a warm AD-request control. Eighteen original controls match six frozen overlap client packets and 80 typed exact-source replies. Direct state distinguishes exact keys from a covering fallback and proves actual longest selection in the narrow-first schedule. This closes the stated exact-source query-form gap. The later broad-first and two-view extensions supply their stated route portions; held broad-first across views and other Q043 transitions remain open.


The [broad-expiry route comparison](../evidence/s05/broad-expiry-routes/README.md) adds 290 processes across all 12 native positions, both client/ECS families and validation settings with stale serving disabled. Rust selects the live narrow answer without another peer query and removes the expired broad entry, index and exact charge; original counterparts retain the live narrow entry but fetch a new global answer. Exact original packet controls and raw auditing close this broad-expiry route gap. Other stale policies, cross-view reconfiguration and broader Q043 obligations remain open.

The [shorter-source socket comparison at `6d819796`](../evidence/s05/short-source-routes/README.md) verifies 584 original/stock/observer processes across all 12 supported native positions, both client/ECS families and validation settings, including eight matching original parent controls. Its 1460 workload replies, 500 original direct observations and 672 native snapshots preserve the original broad/refetch versus native narrow-selection difference. The live direct-state gap is closed; the expiry and view extensions below cover inside/outside socket clients and static alternating views. IPv6 upstream sockets, other Q043 schedules and independent approval remain open.

The [outside-client expiry comparison at `549a9b93`](../evidence/s05/expired-short-source/README.md) covers all 12 supported native positions, both client/ECS families and validation settings. Its 298 qualified processes include matching expiry and live-refactor parent controls; 600 workload replies, 314 original direct observations and 288 native snapshots verify exclusion during an 850 ms held refresh while expired narrow data remains retained. Both servers return fresh TTL-90 scope-zero data after release. The covered-client extension below adds the inside expiry schedule. The later view extension covers static alternating clients; IPv6 upstream sockets, other Q043 obligations and independent decisions remain open.

The [covered-client expiry comparison at `5489b344`](../evidence/s05/expired-inside-source/README.md) adds all 12 native positions, both client/ECS families and validation settings. Its 298 qualified processes record 888 workload replies, 410 original direct observations and 480 native snapshots, with matching live and outside-expiry parent controls. During the 850 ms held refresh, Rust serves stale narrow `.25`, TTL 30 and EDE 3 while original waits for fresh global `.99`, TTL 90. Both finish warm on fresh global data without further peer work. Native snapshots prove stale selection with one active flight and fresh selection after completion; arrival and completion counts remain distinct. Signatures remain valid during this RRset TTL-expiry test. The later view extension covers static alternating clients; IPv6 upstream sockets, other Q043 obligations and independent decisions remain open.

### Source zero and configured prefix caps

The [combined source/cap campaign](../evidence/s05/special-source-cap-routes/README.md) qualifies 4,036 processes over 26 inferred source classes and both family cap profiles at all 12 native positions, with validation off/on. Exact original controls, raw auditing and direct source/key/network/report/cache observations close the listed special-source and IPv6 cap route gaps. Per-step work remains distinct even though aggregate peer totals match. Source/privacy decisions, trusted-proxy claims, view reconfiguration, negative cross-view transitions, remaining IPv6 source/cap combinations and other Q043 obligations remain open. The [synergy assessment](../evidence/s05/EVIDENCE-SYNERGIES.md) maps shared campaigns to the remaining work.


The [source-zero route chronology](../evidence/s05/source-zero-routes/README.md) adds 290 processes across all 12 native positions, both client/ECS families and validation settings. Original counterparts omit upstream /0 and select the unscoped entry warm; Rust sends address-free /0 and selects the separately retained covering entry with a /0 echo. Both add zero warm peer work. Direct cache selection, exact original client controls and full raw auditing close these peer-disclosure and warm-echo route gaps; the lifecycle extension below supplies static source-zero view/expiry checks; broader Q043 obligations stay open.

The [source-zero view lifecycle](../evidence/s05/source-zero-views/README.md)
qualifies 2,344 processes, including 40 original common controls. Across all
12 declared positions, both client/ECS and physical upstream families and
validation settings, Rust retains four distinct exact-zero/covering objects
in two views. A short special entry is removed without refetching its live
covering sibling; a short covering entry permits zero's exact fallback and
is refetched by the ordinary source. All 768 observer profiles release the
exact expired charge and index member; 8,832 warm selections are direct.
Original app groups instead retain one private answer each. Their controls
remain separate from the core's unscoped/covering primitive. Actual elapsed
expiry and disabled-stale policy are observed. Source-zero static view/expiry
route evidence is complete; other publication orders, mixed-source/validation
transitions, management changes, load and structural coverage remain open.

The [zero-cap comparison](../evidence/s05/native-zero-coexistence/README.md) held an unscoped answer and a covering `/0` answer in one view. Across 128 Rust and 64 pinned-original processes, both entries expired independently on DoT and DoH/2. With both entries live, an explicit source-zero client selected the covering answer in Rust and the unscoped answer in Technitium. Compare the selected answer, cold ECS echo and signature visibility separately from peer work. Ordinary warm reads added no queries.

### Static views and peer ECS provenance

The [alternating-view comparison at `fa89b590`](../evidence/s05/short-source-views/README.md) closes the static cross-view shorter-source gap across all 12 native positions, both client/ECS families and validation settings. Its 584 processes record 2900 workload replies, 1076 original direct observations and 1248 native snapshots, with matching plain-core parent controls. Both implementations retain each view's live/stale answer, preserve the sibling through held refresh and finish warm on the correct data. Original forwarding groups omit public ECS and expose private /32 or /128 warm scope; Rust transmits only public prefixes and reports public scope. The first validating original scope variation is preserved in the records. These observations close the stated peer-disclosure matrix; the following extension covers absent-peer-ECS replies. Broader Q043 schedules, load and independent decisions remain separate.

The [absent-peer-ECS comparison at `728d4513`](../evidence/s05/absent-peer-ecs-views/README.md) closes that reply-provenance/view gap across all 12 native positions, both client/ECS families and validation settings. Its 576 processes record 2880 workload replies, 1056 original observations and 1248 native snapshots. All 192 original profiles were compared with the frozen parent before Rust replay. Original warm replies expose private /32 or /128 markers; Rust reports public zero, retains absent provenance and selects each view's correct live/stale/fresh data. Distinct native stored source keys remain visible even when both index networks are /0. A correlated raw explicit-scope-zero substitution is rejected. Other Q043 schedules, load and independent decisions remain open.

### Signed denials and validation schedules

The [DO/AD request comparison](../evidence/s05/exact-overlap-routes/README.md), also linked to Q044, records original AD set on cold DO=0/AD=0 replies and clear on warm reads, even when a warm client sets AD. Rust follows the request DO-or-AD preference consistently for validated data. Both withhold signatures with DO clear. Keep `S05-ECS-AD-REQUEST` pending independent review; this valid-A schedule supplies no invalid-proof, cold AD-request, CD, other-RRset or MC/DC credit.


The [signed TTL-zero denial matrix](../evidence/s05/signed-zero-denial/README.md) adds 48 original/stock/observer processes, 288 resolver replies and direct observations of broad-scope removal and live-sibling retention. It covers UDP in both ECS families and validation settings. TTL, ECS echo, nonvalidating proof visibility and DNSSEC peer-work differences remain pending independent decisions.

The [encrypted signed-denial extension](../evidence/s05/encrypted-zero-denial/README.md) covers default, conditional and named DoT/DoH2 routes in 288 original/stock/observer processes, with both ECS families and validation settings. Its 192 positive route controls distinguish the default, competing rule and selected named backend. The observed TTL, ECS, proof and request-count differences remain pending independent decisions; other source/view combinations remain open; the IPv6 extension below supplies the corresponding denial route checks.

The [IPv6 encrypted denial extension](../evidence/s05/ipv6-encrypted-zero-denial/README.md)
adds 384 source-bound processes: 96 fresh original IPv4 controls, 96 original
IPv6 and 192 native stock/observer trials. All 1152 original common/extension
reply comparisons preserve client inputs, typed state and peer work with zero
client TTL difference. Main trials repeat both ECS families, validation modes
and NXDOMAIN/NODATA at the default, conditional and named DoT/DoH2 positions.
Actual AF_INET6 listeners, `::1` source binding, independent served proofs,
route controls and cache state passed raw auditing. This supplies the stated
IPv6 signed-denial route evidence; negative cross-view transitions and other
Q043 schedules remain open. Session counts here use the default native policy.

The [CD/checked route comparison](../evidence/s05/checked-ecs-routes/README.md) repeats the frozen valid/altered-signature schedule across all 12 supported UDP/TCP/DoT/DoH2 positions and both ECS families. Its 292 processes include matching original parent controls; 1752 workload replies, 600 original direct observations and 672 native snapshots pass. AD, cold echo, diagnostic and deferred-work differences remain separate pending decisions. Cross-view transitions, other RRsets, IPv6 upstream sockets and load remain open.

At `68700e9`, the six signed DoT and DoH/2 profiles recorded 512 client replies across stock and instrumented Rust daemons and 256 cache selections. The [native zero-cap](../evidence/s05/resolver-ecs-cap-zero-native-68700e9-pair.json) and [unsolicited iterative ECS](../evidence/s05/resolver-iterative-unsolicited-ecs-native-68700e9-pair.json) pairs also ran again. Q043 still requires the remaining route, view and validation combinations and independent review of the differences below.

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
- A broad-first normal resolver lookup can satisfy the later narrow-address query before that query reaches the peer. The [measured broad-first control](../evidence/s05/resolver-ecs-overlap-reverse-reference.json) records one retained /16 entry and peer counts `[1, 0, 0]`. Use direct cache priming for the two-entry reverse insertion comparison; do not report the normal broad-first sequence as a dual-entry selection test.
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

Repeat source-zero selection across views and change the configuration during service. Vary stale policy, expiry order, special-use addresses, upstream IPv6 transport and the remaining source, scope and RRset combinations. Keep RRset expiry separate from signature expiry. Review answer selection, ECS disclosure and echo, AD/CD/DO, proof visibility and peer work independently in the [adjudication queue](../evidence/s05/COMPATIBILITY-ADJUDICATION.md). Load qualification, structural coverage and S05/S06 acceptance remain open.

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
