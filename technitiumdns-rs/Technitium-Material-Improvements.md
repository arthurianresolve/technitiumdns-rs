# Material improvements and open checks

[Campaign freshness](#campaign-freshness) · [Authority views](#authority-views) · [Online review](#online-authority-review) · [Feed edits](#feed-configuration-and-resource-diagnostics) · [Resource reports](#resource-reports) · [Implementation status](#implementation-status-of-all-recommendations) · [Recommendation ledger](#exhaustive-comparative-matrix-recommendation-ledger)

**S01 and S03–S06 remain open.** Complete the [integrated S05/S06 review](Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) before advancing to S07. The [slice gates](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) distinguish comparison results from acceptance.

The [S03-HTTP-PHYSICAL-001 retry](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#http-retry-publication-at-e15ff9d9)
passed 72 fresh HTTP/2 and HTTP/3 daemon processes and 36 raw reconstructions
with task-local aioquic 1.3.0. Those captures retain their schema-six producer;
newer schema-seven evidence remains selected. Independent review is pending.

The 18 work items below cover all 16 slices. The [ledger](#exhaustive-comparative-matrix-recommendation-ledger) tracks 73 items individually, covering 72 comparative tasks and the Q046 resource report.

| Slice | Work | Evidence or implementation | Remaining work |
|---|---|---|---|
| S00 | Campaign freshness | The [registry](../evidence/campaign-inputs.json) tracks 32 campaigns and their inputs. | Repeat affected runs. Keep missing historical host identities explicit. |
| S01 | Resource reporting | [Q046](#resource-reports) separates [native UDP/TCP ownership](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md) from managed reservations and reports candidate-only Hickory Recursor, ordinary Resolver and explicit-peer socket ownership. | Review the paired observations and extend coverage to signed workloads, DNSCrypt and QUIC. |
| S02 | Codec and fuzz testing | 10,000 seeded round trips cover ANAME, FWD, APP and opaque extensions. | Extend signed-message and transfer-boundary checks in S07. |
| S03 | DoT handshake | The [listener TLS campaign](../evidence/s03/LISTENER-TLS-PAIR-REVIEW.md#current-source-handshake-qualification) isolated deadline expiry and handshake success in 20 profiles across two builds. | Independently review four candidate pairs. Q037 and daemon coverage remain open. |
| S04 | Feed refresh | [Q047](#feed-configuration-and-resource-diagnostics) covers two reviewed manual URL changes. | Review the measured parser/enable comparisons; review startup/edit-triggered automatic overlap and retain periodic-expiry gaps. Make group and feed edits atomic in S09. |
| S04 | Policy simulation | [Saved policy checks](../evidence/s04/policy-ef475e9c/README.md) identify the group, matching rule and supplied CNAME targets. | Add live attribution in S08 and operator access in S09. |
| S05 | Resolution and forwarding | The [integrated comparison](../evidence/s05/integrated-forwarder-0679be00/README.md) covered 134 release tests and 162 daemon processes at `0679be00`. The [FIN comparison](../evidence/s05/doh-fin-comparison-444859f0/README.md) matched the frozen diagnostics. | Requalify the caller and retry deadlines. Resolve the [comparison differences](../evidence/s05/COMPATIBILITY-ADJUDICATION.md). |
| S06 | Authority views | [Q048](#authority-views) selects by destination, then client prefix. | Compare recursive work and publication across transports. TSIG selection remains unsupported. |
| S06 | Online publication | [Q049](#online-authority-review) checks the digest and base generation over a private Unix socket. | Review recovery and disconnects. Add identity and permissions in S09. |
| S07 | Zone transfers | [Reference captures](../evidence/s07/ZONE-TRANSFER.md) cover transfer behaviour. | Implement serial arithmetic, TSIG, interrupted transfers, deadline-aware refresh and restart. |
| S08 | Query history | Transport and resolver counters cover aggregate work. | Record decision origin, redact before storage and bound retention, pagination and drop counts. |
| S09 | Configuration | Local authority changes use a durable writer. | Check [v15 contracts](Technitium-Rust-API-Checks.md), permissions, activation, listener rollback, import and restart. |
| S10 | Key lifecycle | Rust validates signed answers. | Implement signing, parent DS confirmation, rollover, retirement and recovery. |
| S11 | Lease ownership | Q032 defines reservation and DNS ownership cases. | Reconcile lease-owned A and PTR records in an isolated DHCPv4 scope. |
| S12 | Application hooks | [A10](Technitium-Rust-Source-Audit.md#a10-application-loading-and-hook-order) records hook order. | Define versioned contracts, quotas, cancellation and failure handling. |
| S13 | Replication | Q030 defines selective replication. | Check node-local state, atomic checkpoints, retry, promotion and mixed versions. |
| S14 | Service recovery | Disposable install-root tests cover rollback and removal. | Verify migration and recovery on booted x86-64 and ARM64 systemd hosts. |
| S15 | Release qualification | CI checks [Q042 reports](../evidence/s15/q042-7212323b/README.md) under the [reference plan](../tools/perf/Q042.md). | Complete deviation review, measured decision coverage and [target-host qualification](../evidence/performance/q042-qualification-plan.json). |

## Campaign freshness

At the [merged verification `873a8b3a`](../evidence/material-improvements/verification-873a8b3a-s03-merge.json),
all **31 campaign input sets require requalification** on the schema-6 runtime.
The aggregate gate passes Q046/Q045 and next rejects integrated forwarding.
The workspace passes 1,296 tests and 113 focused checker tests. No campaign
baseline, deviation approval or slice acceptance advances with this merge.

The [route-sharing checkpoint](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md)
records 14 successful checks and 17 remaining campaigns on the earlier runtime. Q045, Q046,
integrated forwarding and S03 replay passed there. Strict replay stopped at S05 retry
deadlines. The schema-7 pair requalifies Q046 alone. Q042 still needs target-host measurements.

### Ownership replay before route sharing

[Fresh forwarding and FIN replay at `30757360`](../evidence/material-improvements/replay-30757360-forwarder-fin.json)
passes both checks on the ownership-reporting runtime. Only these baselines
advance: two unchanged input sets and 29 requiring requalification out of 31.
Current Q046 checks pass; the aggregate gate next rejects stale S03 source
inventory. Provenance adapters described below were corrected and regression
tested in the [ownership verification](../evidence/material-improvements/verification-61ac5547-ownership-merge.json).
Independent review, MC/DC and slice acceptance remain open.

### Earlier replay at `19930949`

**All 31 campaigns had changed inputs** at [`19930949`](https://github.com/arthurianresolve/technitiumdns-rs/commit/19930949fa7ac6eb36835a66417fe79b131f0b73). The [replay](../tools/reference/replay_campaigns.py) ran all 31 checks. One historical check passed, 29 failed and target-host qualification lacked the required measurements. No baseline advanced.

| Scope | Campaigns | Replay result | Next check |
|---|---:|---|---|
| Source or producer checks | 27 | Retained inputs no longer matched, including integrated forwarding, explicit DoH FIN and UDP destination selection. | Repeat affected captures. The [UDP release replay](../evidence/s03/UDP-DEST-SITE-INVENTORY.md) also needs its original instrumented binary, which was missing locally. |
| Native admission | 1 | The [archive checker](../tools/reference/admission_cache_refresh.py#L172) expected a missing `source_commit` field. | Verify the recorded build identities before rerunning admission. |
| S05 follow-ups | 1 | One check passed, 40 were stale and two failed. Validation lifetimes and the denial-bounds archive both lacked `source_commit` in the [build check](../tools/reference/verify_zero_coexistence.py#L66). | Reconcile the [lifetime](../tools/reference/verify_validation_lifetimes.py#L182-L183) and [denial](../tools/reference/verify_denial_bounds.py#L151-L152) records. Repeat stale captures. |
| Q042 shared host | 1 | Historical results replayed successfully. | Use these only for diagnostics. |
| Q042 target host | 1 | Six required input groups were missing. | Supply the [target-host measurements](../evidence/performance/q042-qualification-plan.json) before judging performance. |

The [forwarding and FIN replay at `4975924f`](../evidence/material-improvements/replay-4975924f-forwarder-fin.json) passed before the Hickory cache changes. These checks stopped before they could establish a new DNS reply difference. The separate [Q046 check](#resource-reports) uses its own source scope.

Check committed inputs with `python3 -B tools/reference/evidence_freshness.py --committed-only`. Run `python3 -B tools/reference/replay_campaigns.py --jobs 4` from a clean checkout. See the [replay instructions](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay) and [S05 verifier](../evidence/README.md#offline-verification).

[Qualification history](../evidence/README.md#current-runtime-qualification) · [Adjudication queue](../evidence/s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness) · [Transport pair review](../evidence/s03/current-refresh-c1ee97d7/README.md) · [Policy and feed trials](../evidence/s04/policy-7212323b/README.md)

## Authority views

The optional `views` array gives each named view its own `zones` and optional `locally_served_zones` flag. One publication commits the default namespace and all views. In-flight queries retain their original generation.

| Selection step | Rule |
|---|---|
| Destination | Prefer the longest matching `destinations` prefix. An omitted list matches every listener. An unknown destination cannot match a scoped view. Wildcard UDP uses the packet destination and QUIC uses the local connection address when available. |
| Client | Break ties with the longest matching `clients` prefix. Treat IPv4-mapped addresses as IPv4. Declaration order has no effect. |
| No matching view | Use the default `zones`. |
| Matched view without the zone | Recursion may continue. The default authoritative namespace stays hidden. |

The [manifest checks](../crates/tdns-authority/src/zone.rs) reject ambiguous selectors, mapped prefix aliases, host bits, empty client sets and invalid identifiers. Limits are 8 MiB, 128 views, 1,024 prefixes of each kind, 65,536 selector pairs and 4,096 zones within the shared name budget. The [Q048 tests](../evidence/s06/destination-views-current/README.md) cover IPv4 and IPv6 ingress. The [Technitium source review](../evidence/s06/destination-views-source-gap.md) found one global zone tree.

## Online authority review

Add `--authority-state STATE_DIR --authority-control` to the [daemon configuration](../crates/tdnsd/src/main.rs). Use a private directory with mode 0700. The local [Unix socket](../crates/tdnsd/src/authority_control.rs) is `STATE_DIR/authority-control.sock` with mode 0600. Online commands use the running resolver configuration and reject a separate `--resolver-config`.

```sh
tdnsd authority preview --online --state STATE_DIR --manifest CANDIDATE_JSON
tdnsd authority approve --online --state STATE_DIR --manifest CANDIDATE_JSON --sha256 REVIEWED_DIGEST --base-generation REVIEWED_GENERATION
```

| Stage | Operator check |
|---|---|
| Preview | Review view assignments, local zones, ownership and RRset changes. Preview stages no durable state. |
| Approval | Supply the exact digest, base generation and requested removal confirmations, including `--confirm-remove-view VIEW ZONE` for a scoped zone. The writer rechecks snapshot identity under lock. A stale base or changed candidate fails approval. |
| Disconnect | The daemon joins the writer even if the operator disconnects. If the reply is lost, inspect the active generation before retrying. |
| Restart | The daemon can recover a stale socket only after acquiring the store lock. It refuses regular files and symlinks and removes only its own socket inode at shutdown. |

## Feed configuration and resource diagnostics

[`ManagedFeed::reconfigure`](../crates/tdns-engine/src/feeds.rs#L128-L220) checks the configuration generation under the writer lock before publication. Disabling a feed hides its rules and preserves its cache. Each source has separate validators and cache files.

| Manual edit during a held download from A | Rust | [Pinned Technitium API](../evidence/s04/FEED-PUBLICATION.md#url-edits-during-a-held-download) |
|---|---|---|
| A → B | Discards the late response, preserves A’s accepted file and shows no rules for B. | Keeps A’s rules visible until completion, then overwrites A’s file with the late response. |
| A → B → A | Returns `Superseded` and discards the obsolete rules and validator. | Publishes the late response and uses its validator on the next request. |

The [independent review](../evidence/s04/Q047-DEVIATION-DISPOSITION-REVIEW.md) approved only these two schedules. [MI-063](#check-063) tracks the remaining Q047 comparisons and S09 transactions.

## Resource reports

Enable `--resource-report` for Q046 (`S01-RESOURCE-001`). On Linux, [`SIGUSR1`](../crates/tdnsd/src/main.rs#L1023-L1031) adds a running report to standard error. At shutdown the daemon [waits up to 100 ms](../crates/tdnsd/src/main.rs#L1042-L1069) for monitored work to settle after services join. Both reports are opt-in.

| Record | What it measures | Limits |
|---|---|---|
| [`resource_budget version=3`](../crates/tdnsd/src/main.rs#L1085-L1108) | Phase, ingress and encrypted-client limits, request size and process RSS when available. | Per-listener ingress ownership is unavailable. RSS has no configured hard budget. |
| [`client_admission version=1`](../evidence/s03/CLIENT-FAIRNESS.md#operator-contract) | Client counts and limits. | A busy or poisoned registry reports `unavailable=true reason=busy_or_poisoned`. |
| [`native_resource_budget version=6`](../crates/tdns-resolver/src/pool.rs) | Workers, queue and flight limits, waiters, background permits, cache charges, expiry reclamations, FIFO evictions, plain retry misses and failure TTL. Optional validation reuse reports per-route entries and charges. | Failure bytes have no configured limit. |
| [`native_persistent_cache_ownership version=1`](../crates/tdns-resolver/src/pool.rs) | When native persistence is enabled, reports its separate entry and byte limits and current estimated charge; lock contention is unavailable. Disabled persistence emits no owner record. | Candidate-only; this is a separately bounded cache owner and must be budgeted separately from the native answer cache. |
| [`hickory_cache_ownership version=2`](../crates/tdns-resolver/src/pool.rs) | Iterative Recursor and ordinary Resolver counts; approximate positive and validated response-cache entries; RRset validation-cache entries; MTL ladder entries and charged bytes; and nonblocking name-server pool and connection-cache occupancy. | Candidate-only. Busy owner or cache locks report unavailable. It does not report response-cache bytes, sockets, or equivalent original-server gauges. |
| [`native_socket_ownership version=1`](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md) | Native UDP sockets being created or bound, established TCP streams including default DoT and DoH/2, and polled connection attempts still in progress. | Excludes managed pools. Absent native mode and other transports report unavailable. |
| [`explicit_peer_socket_ownership version=1`](../crates/tdns-resolver/src/forwarder_resources.rs) | Direct explicit-peer UDP socket creation and ownership, TCP fallback streams, and pending TCP connection attempts. | Candidate-only. Managed encrypted-pool reservations remain separate; the original has no equivalent socket-owner gauge. |
| [`dnscrypt_state_ownership version=1`](../crates/tdns-dnscrypt/src/server.rs) | Active decrypted reply owners and bounded shared-key and replay-nonce entries. Atomic best-effort sampling does not retain DNSCrypt key state. | Candidate-only entry counts; key bytes, socket ownership and process-wide DNSCrypt residency remain unmeasured. |
| [`forwarder_resource_budget version=3`](../crates/tdns-resolver/src/forwarder_resources.rs) | Active and queued work, waiters, flights, answer and failure cache charges, expiry records and omitted diagnostic counts. | Peers and views share capacity. Omitted text is discarded. |
| [`process_descriptors version=1`](../crates/tdnsd/src/main.rs#L1173-L1218) | Linux process-wide file and socket descriptor totals. `open_fds` includes the sampler’s `/proc/self/fd` handle. | No owner attribution. Failed or unsupported samples report both counts and `sampler_fd_included` as unavailable. These totals fall outside the paired comparison. |
| [`resource_unmeasured version=4`](../crates/tdnsd/src/main.rs#L1126-L1130) | Names unconfigured RSS, socket-buffer and descriptor budgets. | Encrypted pool residency, cache owners outside registered Recursor and Resolver instances (other than the separately sampled native persistent cache), DNSCrypt byte residency and non-QUIC retirement remain unavailable. DNSCrypt state entry counts are reported separately. Reported Hickory caches are separate candidate-only observations. |

**Reading a sample.** Missing or busy monitors are unavailable. A measured zero requires a successful sample. Cache charges track admission and may persist at idle. [Managed reservations](../crates/tdns-transport/src/connection_pool/resources.rs#L5-L43) can include waiting callers and draining QUIC connections. Endpoint and aggregate counts overlap. Independently sampled counters cannot establish a physical socket total.

For eligible DO=1 plain UDP retries, `cache_plain_signature_misses` counts fresh entries without signature capability. `cache_plain_ttl_misses` counts expired matches. Reclaimed entries contribute to neither counter.

| Q046 evidence | Observation | Limit |
|---|---|---|
| Two [pinned-original runs](../evidence/material-improvements/original-resource-reporting/README.md) | One worker, a 50-task queue and DoT reuse. Both iterative retries queued before release, correcting the [earlier observation](../evidence/material-improvements/original-resource-reporting/README.md#why-the-native-repeat-observation-changed). | Process defaults and the shared-work budget were outside the capture. |
| [Shared-flight review](../evidence/material-improvements/S01-RESOURCE-NATIVE-REPEAT-DISPOSITION.md) | Both sides sent zero extra queries after release. The review withdrew the earlier exception for extra work. | The 10,000 ms client window and 3,200 ms hold describe the test. Bootstrap and warm reads remain candidate-only. |
| [Current schema-7 comparison](../evidence/material-improvements/candidate-resource-comparison.json) at `d032896c` | Two fresh captures checked 42 samples each. The verifier matched 13 original fields, recorded 25 candidate-only fields, and rejected 63 candidate plus 14 original controls. Q046 source freshness batches Git reads and skips projections for identical capture, HEAD, and worktree inputs; source-scope tests cover the fast path and one projection per changed owner. | [The current schema-7 fixture](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md#current-schema-7-pair) adds direct explicit-peer UDP ownership and requalifies the candidate source. The [unsigned-schedule source-policy replay](../evidence/material-improvements/q046-unsigned-scope-7f64fe9e/README.md) passed 28 tests and reused both captures. The default-feature pair retains its unsigned scope; the [DNSCrypt lifecycle pair](../evidence/material-improvements/dnscrypt-ownership-v2/README.md) separately measures candidate-only logical payloads and Linux listener ownership. Original DNSCrypt counterparts, full heap/buffer residency, signed-load residency, QUIC ownership and independent review remain open. |
| [Schema-5 comparison](../evidence/material-improvements/q046-schema-5-6786ae5a/candidate-resource-comparison.json) at `6786ae5a` | Two captures matched 13 original fields. The verifier rejected 46 candidate and 14 original controls. | [Q046 cache captures](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md#historical-schema-5-hickory-capture-at-6786ae5a) and [socket cancellation tests](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md#native-udp-to-tcp-timeout-and-cancellation-regressions) measure Rust ownership only. See [MI-073](Technitium-Comparative-Matrix.md#mi-073). |

## Verification and acceptance

Use the [implementation evidence](../evidence/material-improvements/README.md) and [earlier implementation checks](../evidence/PLAN-HISTORY.md#improvement-verification) for commands, failed probes and build-specific results. Only a reviewed [slice acceptance record](Technitium-Rust-Architecture.md#slice-acceptance-record) closes a gate.

## Implementation status of all recommendations

**57 implemented to the cited scope · 9 partial · 7 planned.** These labels describe implementation. The ledger lists the remaining comparisons, reviews and decisions.

| Status | Recommendations | Meaning |
|---|---|---|
| Implemented to the cited scope | MI-001–036, MI-038, MI-040, MI-042–049, MI-051–052, MI-056, MI-066–073 | The linked implementation or regression covers the stated behaviour. |
| Partial | MI-037, MI-039, MI-041, MI-050, MI-057–059, MI-061, MI-063 | The implementation covers a subset or exists only in a development trial. |
| Planned | MI-053–055, MI-060, MI-062, MI-064–065 | The capability remains unimplemented. |

## Exhaustive comparative-matrix recommendation ledger

Select a task for its evidence in the [comparative matrix](Technitium-Comparative-Matrix.md). The IDs identify [behaviour questions](Technitium-Rust-Behaviour-Questions.tsv), cases and [deviations](Technitium-Rust-Compatibility-Deviations.tsv). MI-073 covers the [resource reports](#resource-reports).

### Routing and transport

| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |
| --- | --- | --- | --- |
| `MI-001` | <a name="check-001"></a>[Authority views](Technitium-Comparative-Matrix.md#mi-001) | `Q048`<br>`S06-LOCAL-001`<br>`S06-LOCAL-002`<br>`S06-PUBLISH-001` | Vary destination, client and ECS independently. Compare namespace, recursive work and publication across transports. |
| `MI-002` | <a name="check-002"></a>[DoT pool lifetime](Technitium-Comparative-Matrix.md#mi-002) | `S03-POOL-LIFECYCLE-001`<br>`S05-DOT-REUSE` | Rotate source and trust under load. Compare handshakes, open sockets and p99 with equal connection limits. |
| `MI-003` | <a name="check-003"></a>[DoH/2 reuse](Technitium-Comparative-Matrix.md#mi-003) | `S05-FORWARD-003`<br>`Q033`<br>`S05-DOH-REUSE` | The [origin-port correction](../evidence/s05/DOH-ORIGIN-AUTHORITY.md) now matches the non-default authority in 12 fresh native runs; DO-bit and unpooled FIN replay differences remain open. Compare conditional/named native FIN, HTTP/1.1, reset and trust reload with Technitium. The [native default FIN pair](../evidence/s05/native-doh-fin-ca372bd6/README.md) matches 84 client replies but leaves DO, unpooled replay and authority findings open. Measure latency under matched load and review cross-view reuse, ECS and [unclassified receives](../evidence/s05/DOH-CONNECTION-PROFILE.md#interrupted-udp-observations). |
| `MI-004` | <a name="check-004"></a>[DoQ isolation](Technitium-Comparative-Matrix.md#mi-004) | `S05-FORWARD-005`<br>`S05-DOQ-SESSION-ISOLATION` | Rotate trust with one slot. Count draining sessions, refused streams, duplicate sends and cross-view reuse. |
| `MI-005` | <a name="check-005"></a>[HTTP Age](Technitium-Comparative-Matrix.md#mi-005) | `S03-NATIVE-DOH-AGE`<br>`S05-FORWARD-002`<br>`S05-DOH-AGE` | Match native observations with Technitium. Compare positive and negative expiry on a reused HTTP/2 session. |
| `MI-006` | <a name="check-006"></a>[UDP encoding](Technitium-Comparative-Matrix.md#mi-006) | `S03-UDP-002`<br>`Q021`<br>`S03-UDP-001` | Review 27 EDE-priority and two no-EDNS glue differences. Extend [signed encoder tests](../evidence/s03/udp-boundaries/DNSSEC-REGRESSIONS.md) to S07 transfers. |
| `MI-007` | <a name="check-007"></a>[Forwarder recovery](Technitium-Comparative-Matrix.md#mi-007) | `S05-FAILURE-001`<br>`S05-FORWARD-002` | Match load and measure sends, recovery time and p99. |
| `MI-008` | <a name="check-008"></a>[Client fairness](Technitium-Comparative-Matrix.md#mi-008) | `S03-CLIENT-FAIRNESS-001`<br>`S05-ADMISSION-001`<br>`S05-ADMISSION-002`<br>`S03-CLIENT-FAIRNESS` | Obtain a matched Technitium observation or review the evidence gap. Measure admission and cancellation decision pairs. Keep the deviation pending independent review. |
| `MI-009` | <a name="check-009"></a>[Waiter cancellation](Technitium-Comparative-Matrix.md#mi-009) | `S05-WAITER-CAP`<br>`S05-ADMISSION-002`<br>`S05-SHARING-002` | Distinguish immediate TCP FIN from deadline expiry. |

### ECS and validation work

| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |
| --- | --- | --- | --- |
| `MI-010` | <a name="check-010"></a>[Overlapping ECS scopes](Technitium-Comparative-Matrix.md#mi-010) | `S05-ECS-001`<br>`S05-ECS-LONGEST` | Hold both requests at the peer, release the broad answer first and check selection across views during refresh. |
| `MI-011` | <a name="check-011"></a>[Exact ECS sources](Technitium-Comparative-Matrix.md#mi-011) | `S05-ECS-EXACT` | Review the extra fetch and selected scope through expiry. |
| `MI-012` | <a name="check-012"></a>[AD without DO](Technitium-Comparative-Matrix.md#mi-012) | `S05-ECS-AD-REQUEST` | Test cold requests, checking-disabled reads and invalid proofs. |
| `MI-013` | <a name="check-013"></a>[Broad scope expiry](Technitium-Comparative-Matrix.md#mi-013) | `S05-ECS-001`<br>`S05-ECS-EXPIRED` | Enable stale serving and change views during refresh. |
| `MI-014` | <a name="check-014"></a>[Explicit source zero](Technitium-Comparative-Matrix.md#mi-014) | `S05-ECS-ZERO-COLLISION` | Vary priming order and expiry independently per view. |
| `MI-015` | <a name="check-015"></a>[Signed zero cap](Technitium-Comparative-Matrix.md#mi-015) | `S05-NATIVE-ECS-CAP0` | Expire scoped and unscoped entries during reload. |
| `MI-016` | <a name="check-016"></a>[Private client identity](Technitium-Comparative-Matrix.md#mi-016) | `S05-ECS-001` | Check disclosure and reuse after configuration changes. |
| `MI-017` | <a name="check-017"></a>[Public ECS cost](Technitium-Comparative-Matrix.md#mi-017) | `S05-ECS-VALIDATION-WORK` | Hold partitioning fixed and count leaf, DS and DNSKEY work. |
| `MI-018` | <a name="check-018"></a>[ECS inference and caps](Technitium-Comparative-Matrix.md#mi-018) | `S05-NATIVE-ECS-INFER-SPECIAL`<br>`S05-ECS-CAP-REPLY`<br>`S05-ECS-V6-CAP-REPLY` | Vary the trusted proxy and supplied public subnet independently. Check the upstream address, cache key and cold and warm echoes in both IP families. |
| `MI-019` | <a name="check-019"></a>[Validation reuse](Technitium-Comparative-Matrix.md#mi-019) | `S05-ECS-VALIDATION-WORK` | Repeat overlap trials with reuse enabled and disabled. |
| `MI-020` | <a name="check-020"></a>[Native zero cap](Technitium-Comparative-Matrix.md#mi-020) | `S05-ECS-001`<br>`S05-NATIVE-ECS-CAP0` | Observe unsigned cache entries through route reload. |

### Resolution and cache

| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |
| --- | --- | --- | --- |
| `MI-021` | <a name="check-021"></a>[Unsolicited ECS](Technitium-Comparative-Matrix.md#mi-021) | `S05-ECS-001`<br>`S05-ECS-UNSOLICITED` | Review rejection, failure caching and recovery across clients. |
| `MI-022` | <a name="check-022"></a>[Minimised NXDOMAIN](Technitium-Comparative-Matrix.md#mi-022) | `S05-NEG-MINIMIZED-001` | Compare adjacent reads and duplicate cold NS work. |
| `MI-023` | <a name="check-023"></a>[Plain retry](Technitium-Comparative-Matrix.md#mi-023) | `S05-FAILURE-001` | Review capability and expiry misses under cache pressure. |
| `MI-024` | <a name="check-024"></a>[Malformed EDE](Technitium-Comparative-Matrix.md#mi-024) | `S05-POS-EDE-ADMISSION` | Check BlockedCache differences and stale refresh. |
| `MI-025` | <a name="check-025"></a>[Ordered EDE options](Technitium-Comparative-Matrix.md#mi-025) | [`S03-EDE-OPTIONS-COMPACT-VALID`](../evidence/s03/current/EDE-OPTIONS.md) | Refresh the compiled decision mapping for both option orders. |
| `MI-026` | <a name="check-026"></a>[Oversized diagnostics](Technitium-Comparative-Matrix.md#mi-026) | `S05-FORWARD-002`<br>`S05-MULTI-EDE-BOUND` | Reverse peer order at and around the message limit. |
| `MI-027` | <a name="check-027"></a>[SOA ownership](Technitium-Comparative-Matrix.md#mi-027) | `S05-STALE-001`<br>`S05-NEG-ADMISSION` | Repeat competing negative publications on other routes. |
| `MI-028` | <a name="check-028"></a>[ECS lookup cost](Technitium-Comparative-Matrix.md#mi-028) | `S05-ECS-001` | The production cache uses a hybrid selector with a linear path below 16 scopes and an indexed path at or above 16; locked cache regressions compare it with the linear precedence oracle and cover promotion, replacement, expiry and capacity release. Two source-bound paired trials show near-parity lookup at 1–4 scopes and faster synthetic lookup at 16/64, with unchanged tested vector reservation. A current-candidate release-daemon profile checks 80 dual-stack view/scope cells, exact peer work, raw latency and process RSS. Keep deployment qualification open pending representative scope, hit and churn distributions, target-load memory and tail latency, and independent review. |
| `MI-029` | <a name="check-029"></a>[Expired entry reclamation](Technitium-Comparative-Matrix.md#mi-029) | `S05-CACHE-MAINTENANCE-001`<br>`S05-NATIVE-EXPIRED-EVICTION` | Repeat under sustained production-scale byte pressure. Measure CPU, memory, expiry reclamations and FIFO evictions. Review decision coverage. |
| `MI-030` | <a name="check-030"></a>[Hot answers](Technitium-Comparative-Matrix.md#mi-030) | `S05-CACHE-ADMISSION-001` | Measure churn and contention before changing FIFO. |
| `MI-031` | <a name="check-031"></a>[Stale TTL](Technitium-Comparative-Matrix.md#mi-031) | `S05-STALE-REPLY-TTL`<br>`Q027` | Review the default, upper bound and downstream recovery. |
| `MI-032` | <a name="check-032"></a>[Signature expiry](Technitium-Comparative-Matrix.md#mi-032) | `S05-STALE-001`<br>`S05-STALE-002` | Repeat outage and reconfiguration with a downstream cache. |
| `MI-033` | <a name="check-033"></a>[Incomplete refresh](Technitium-Comparative-Matrix.md#mi-033) | `S05-STALE-002` | Vary ECS scopes and review empty NOERROR replacement. |
| `MI-034` | <a name="check-034"></a>[Signed zero TTL](Technitium-Comparative-Matrix.md#mi-034) | `S05-STALE-002`<br>`S05-ECS-001`<br>`S05-STALE-ZERO-DENIAL` | Check two views and downstream retries. |
| `MI-035` | <a name="check-035"></a>[Contradictory denial](Technitium-Comparative-Matrix.md#mi-035) | `S05-NEGATIVE-SEMANTIC`<br>`S05-VALIDATION-002` | Review checked, checking-disabled and repeated checked reads. |
| `MI-036` | <a name="check-036"></a>[Exact expiration](Technitium-Comparative-Matrix.md#mi-036) | `Q040`<br>`S05-VALIDATION-002` | Separate fresh equality from cached and stale expiry. |
| `MI-037` | <a name="check-037"></a>[Denial synthesis](Technitium-Comparative-Matrix.md#mi-037) | `Q040`<br>`S05-VALIDATION-002` | The [direct-cut role replay](../evidence/s05/q040-multi-role-replay-1d34400b/README.md) covers complete, incomplete and one-record multiple-role NSEC3 DS controls. The [dual-signer follow-up](../evidence/s05/q040-multi-role-replay-15911f8b/README.md) maps child-apex rejection and cross-zone role rejection to stable DS-cut cases. The current-source [two-order daemon handoff](../evidence/s05/denial-handoff/a270ccb1-report.json.gz) uses runtime commit `6e772bdbd18e5f8eb1e271354ddfe3ee7cb3be64`, whose fingerprint matches current `dev` at `c0b4cef296d4ba9431d741958964502dee7b32b6`, and records 52 main-schedule plus 14 iteration-boundary processes, 170 resolver replies, 170 live local-authority controls and 526 physical exchanges. The [pinned-original comparison](../evidence/s05/denial-handoff/DS-CUT-ORIGINAL-COMPARISON.md) repeats the stable DS-cut cases: matching SERVFAIL/AD state, EDE 9 vs EDE 6 and 3 vs 4 / 7 vs 9 cold exchanges, with quiet repeats. The candidate-source freshness gap is closed. Independent review of the EDE and peer-work disposition, the other seven Q040 scope gaps and slice acceptance remain open before considering bounded RFC 8198 reuse. |
| `MI-038` | <a name="check-038"></a>[Validation lifetime](Technitium-Comparative-Matrix.md#mi-038) | `S05-VALIDATION-TTL-CAP`<br>`Q040` | Match entry and byte limits and force eviction on both resolvers. Compare remaining data, signature and proof lifetimes. |
| `MI-039` | <a name="check-039"></a>[Persistent cache](Technitium-Comparative-Matrix.md#mi-039); [implementation evidence](../evidence/s05/MI-039-PERSISTENT-CACHE.md); [prior synthetic trial](../evidence/s05/ROUTE-AND-CACHE-TRIALS.md#mi-039-mixed-expiry-and-policy-changes) | `S05-CACHE-PERSISTENCE-001` | Restore remains experimental. Version 2 adds ordered multi-peer route identities and version-1 single-peer reads. The native resolver persists the narrow unsigned direct-UDP/TCP A, AAAA and SOA-negative address subset, including daemon restart recovery, and exposes separate best-effort persistent-owner limits and live charged usage. The new AAAA and owner-sampling changes still need focused reruns. Hickory Recursor and ordinary Resolver caches and other owners remain memory-only. Compare the supported scope with pinned Knot Resolver and original server where applicable, decide whether to cover the remaining cache owners, and obtain independent review. |

### DNSSEC and encrypted transport

| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |
| --- | --- | --- | --- |
| `MI-040` | <a name="check-040"></a>[Algorithms 18 and 19](Technitium-Comparative-Matrix.md#mi-040) | `S05-PQ-DNSSEC-001`<br>`S05-PQ-DNSSEC-002` | Repeat original comparisons with invalid proofs and named anchors. |
| `MI-041` | <a name="check-041"></a>[Algorithm 18 signing](Technitium-Comparative-Matrix.md#mi-041) | `S05-PQ-DNSSEC-001`<br>`S10-RECOVERY-001` | S10 must test online signing and presigned import. |
| `MI-042` | <a name="check-042"></a>[Independent validators](Technitium-Comparative-Matrix.md#mi-042) | `S05-PQ-DNSSEC-001`<br>`S05-PQ-DNSSEC-002` | Match BIND resolution paths and cross-zone transitions. |
| `MI-043` | <a name="check-043"></a>[Advertised PQ policy](Technitium-Comparative-Matrix.md#mi-043) | `S05-PQ-DNSSEC-002` | Compare strict and ordinary views through DS changes. |
| `MI-044` | <a name="check-044"></a>[DNSKEY reuse](Technitium-Comparative-Matrix.md#mi-044) | `S05-PQ-DNSSEC-001`<br>`S05-DNSKEY-REUSE` | Count original key requests on the BIND rollover schedule. |
| `MI-045` | <a name="check-045"></a>[Parent DS changes](Technitium-Comparative-Matrix.md#mi-045) | `S05-PQ-DNSSEC-002` | Distinguish cached answers from cached failures in diagnostics. |
| `MI-046` | <a name="check-046"></a>[Compact MTL proofs](Technitium-Comparative-Matrix.md#mi-046) | `S05-PQ-DNSSEC-002` | Validate downstream over native DoH through key changes. |
| `MI-047` | <a name="check-047"></a>[MTL rollover](Technitium-Comparative-Matrix.md#mi-047) | `S05-PQ-DNSSEC-002` | Repeat six publications with a downstream validator. |
| `MI-048` | <a name="check-048"></a>[Hybrid TLS](Technitium-Comparative-Matrix.md#mi-048) | `S03-PQ-TLS-005` | Verify group reporting, refusals and certificate rotation. |
| `MI-049` | <a name="check-049"></a>[Encrypted padding](Technitium-Comparative-Matrix.md#mi-049) | `S05-FORWARD-004` | Map the independent query and reply conditions. |
| `MI-050` | <a name="check-050"></a>[TLS first flight](Technitium-Comparative-Matrix.md#mi-050) | [`S03-PQ-TLS-006`](../evidence/s03/TLS-FIRST-FLIGHT.md) | Repeat mixed-share trials when rustls exposes server selection. |

### Authority, filtering and operations

| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |
| --- | --- | --- | --- |
| `MI-051` | <a name="check-051"></a>[Private record types](Technitium-Comparative-Matrix.md#mi-051) | `S07-XFR-001`<br>[`S02-RR-ANAME-001`](../evidence/s02/private-records/records.tsv) | Extend S02 codec checks to S07 transfer round trips. |
| `MI-052` | <a name="check-052"></a>[Online zone approval](Technitium-Comparative-Matrix.md#mi-052) | `Q049`<br>`S06-PUBLISH-001`<br>`S06-PUBLISH-002` | Compare abandoned previews, stale approvals and disconnects. |
| `MI-053` | <a name="check-053"></a>[Secondary expiry](Technitium-Comparative-Matrix.md#mi-053) | `S07-REFRESH-002` | Persist the expiry deadline. Set the retry floor above the remaining lifetime, interrupt the primary and restart. Record the next attempt and when answers stop. |
| `MI-054` | <a name="check-054"></a>[RRset API](Technitium-Comparative-Matrix.md#mi-054) | `S09-API-005` | Distinguish omitted TTL from zero. Compare duplicate updates and partial failures against v15, including publication and serial changes. |
| `MI-055` | <a name="check-055"></a>[Key retirement](Technitium-Comparative-Matrix.md#mi-055) | `S10-RECOVERY-001` | Delay the parent DS update across restart. Verify the old chain and keep recovered keys inactive until authorised. |
| `MI-056` | <a name="check-056"></a>[Empty feed downloads](Technitium-Comparative-Matrix.md#mi-056) | `S04-LISTS-001`<br>`Q022`<br>`S04-LISTS-002`<br>`S04-LAST-VALID`<br>`S04-COLD-RETRY`<br>`S04-FEED-STATUS` | Compare per-feed check times, cold retries and retained rules across restart and concurrent edits. |
| `MI-057` | <a name="check-057"></a>[Rule explanation](Technitium-Comparative-Matrix.md#mi-057) | `S04-EXPLAIN-001`<br>`S04-EXPLAIN-002`<br>`Q023` | Review live rule attribution and repeat disclosure and redaction checks in S08. |
| `MI-058` | <a name="check-058"></a>[Dispatch explanation](Technitium-Comparative-Matrix.md#mi-058) | `S04-IMPACT-002`<br>`S08-ORIGIN-001`<br>`S08-ORIGIN-002`<br>`Q024` | Explain the extra cold queries across route boundaries. Add request-level route, cache and origin attribution in S08. |
| `MI-059` | <a name="check-059"></a>[Installed service](Technitium-Comparative-Matrix.md#mi-059) | [`S14-PACKAGE-001`](../packaging/linux/README.md) | Repeat on booted x86-64 and ARM64 hosts in S14. |
| `MI-060` | <a name="check-060"></a>[Block attribution](Technitium-Comparative-Matrix.md#mi-060) | `S08-ORIGIN-001`<br>`S08-ORIGIN-002`<br>`Q028` | Distinguish local blocks from identical peer answers and identify the blocked name in a CNAME chain. |
| `MI-061` | <a name="check-061"></a>[Partial edits](Technitium-Comparative-Matrix.md#mi-061) | `S09-REVERT-002` | S09 must roll back a listener change when the port is occupied. |
| `MI-062` | <a name="check-062"></a>[Lease-owned DNS](Technitium-Comparative-Matrix.md#mi-062) | `S11-RESERVATION-002`<br>`Q032` | S11 must preserve static owners through lease expiry. |
| `MI-063` | <a name="check-063"></a>[Concurrent feed edits](Technitium-Comparative-Matrix.md#mi-063) | `Q047`<br>`S04-LISTS-001`<br>`S04-FEED-CONFIG-GENERATION` | Held-request regressions and ten original observations now cover parser/enable changes, ABA and no-op settings. The original uses !URL/#URL with an independent canary. New comparisons await independent review. Ten further original observations measure startup and edit-triggered automatic overlap; Rust queued-refresh regressions cover all five configurations. [Ten real-hour original periodic-plus-edit trials](../evidence/s04/periodic-edits-23cf44db/README.md) now match the precommitted model in twenty additional processes, with 726 readbacks and 100 HTTP requests. Current Rust daemon scheduler/API parity, group edits, removal, durable configuration and independent disposition remain owning work; keep Q047 open. |
| `MI-064` | <a name="check-064"></a>[Private query history](Technitium-Comparative-Matrix.md#mi-064) | `S08-ORIGIN-001`<br>`S08-ORIGIN-002` | Change privacy settings and add queries between pages. Check retention, redaction, byte limits, dropped events and DNS availability at capacity. |
| `MI-065` | <a name="check-065"></a>[Setting provenance](Technitium-Comparative-Matrix.md#mi-065) | `S09-REVERT-001`<br>`S09-REVERT-002` | Explain read-only settings and activation requirements. Verify denied edits, read-back and rollback while preserving the v15 response contract. |

### Transport, forwarding and resource follow-up

| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |
| --- | --- | --- | --- |
| `MI-066` | <a name="check-066"></a>[Scoped UDP replies](Technitium-Comparative-Matrix.md#mi-066) | `Q045`<br>`S03-UDP-LINK-LOCAL`<br>`S03-UDP-DEST-001`<br>`S03-UDP-DEST-002` | Requalify the release build and independently review D01–D03. Include the remaining compiled, source-only and unsupported paths in the coverage inventory. |
| `MI-067` | <a name="check-067"></a>[Forwarding index](Technitium-Comparative-Matrix.md#mi-067) | `S05-MULTI-CAP` | Repeat the 63/64/65 boundary under sustained competing traffic on a dedicated host. Measure fairness and recovery before changing either limit. |
| `MI-068` | <a name="check-068"></a>[Warm-cache reads](Technitium-Comparative-Matrix.md#mi-068) | `S15-IO-001`<br>`Q042` | Qualify Q042 target loads independently of loopback cache hits. |
| `MI-069` | <a name="check-069"></a>[Bounded SIEVE](Technitium-Comparative-Matrix.md#mi-069) | `S05-CACHE-ADMISSION-001` | Measure queued callers and review victim order under pressure. |
| `MI-070` | <a name="check-070"></a>[Question backoff](Technitium-Comparative-Matrix.md#mi-070) | `S05-FAILURE-001`<br>`S05-FORWARD-002` | Match post-send timeouts, cancellation and recovery. |
| `MI-071` | <a name="check-071"></a>[Shared lookups](Technitium-Comparative-Matrix.md#mi-071) | `S05-SHARING-001`<br>`S05-MULTI-SHARE-STRICT`<br>`S05-FORWARD-002` | Review opaque EDNS separation, compare signed requests and measure EDE timing for a shared waiter near its deadline. |
| `MI-072` | <a name="check-072"></a>[DoH response caching](Technitium-Comparative-Matrix.md#mi-072) | `S03-DOH-001`<br>`S03-DOH-NO-STORE`<br>`S03-DOH-002` | The [transport regression](../evidence/s03/DOH-SHARED-CACHE.md) verifies that a success and DNS REFUSED reply for the same URL bypass a URL-keyed shared-cache model across two client-selected views. Measure a deployed intermediary and daemon-configured views before claiming deployment behavior. |
| `MI-073` | <a name="check-073"></a>[Resource ownership](Technitium-Comparative-Matrix.md#mi-073) | `Q046`<br>`S01-RESOURCE-001`<br>`S01-RESOURCE-NATIVE-REPEAT`<br>`S01-RESOURCE-NATIVE-SOCKETS` | Replay raw LLVM profiles and independently review the three candidate pairs. The DNSCrypt version-2 monitor now reports logical certificate, shared-key and replay-index payload bytes and a component-local zero socket count; crate regressions cover rotation and an active reply retaining an evicted key. The [Q046 lifecycle pair](../evidence/material-improvements/dnscrypt-ownership-v2/README.md) captures those fields in two DNSCrypt-enabled daemons and attributes the Linux TCP/UDP listener sockets through process-owned kernel inodes. Review its fourteen lifecycle samples at `d032896c` and the [configured-route refresh](../evidence/material-improvements/q046-configured-d032896c/README.md), which restores 13 original mappings after ordered persistence. Broader transport coverage and original DNSCrypt counter counterparts remain open. The [registered QUIC UDP extension](../evidence/material-improvements/Q046-QUIC-SOCKETS.md) adds listener and managed DoQ ownership through poller/draining lifetimes with functional regressions and kernel attribution. Runtime and dependency changes reopen retained capture applicability. Capture independent QUIC lifecycle pairs and original counterparts; measure signed-cache residency, opaque native QUIC, outbound DoH3 and remaining explicit-peer paths. |
