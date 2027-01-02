# Material improvements and open checks

[Campaign freshness](#campaign-freshness) · [Authority views](#authority-views) · [Online review](#online-authority-review) · [Feed edits](#feed-configuration-and-resource-diagnostics) · [Resource reports](#resource-reports) · [Implementation status](#implementation-status-of-all-recommendations) · [Recommendation ledger](#exhaustive-comparative-matrix-recommendation-ledger)

**S01 and S03–S06 remain open.** Complete the [integrated S05/S06 review](Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) before advancing to S07. The [slice gates](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) distinguish comparison results from acceptance.

The 18 work items below cover all 16 slices. The [ledger](#exhaustive-comparative-matrix-recommendation-ledger) tracks 74 items individually, covering 73 comparative tasks and the Q046 resource report.

| Slice | Work | Evidence or implementation | Remaining work |
|---|---|---|---|
| S00 | Campaign freshness | The [registry](../evidence/campaign-inputs.json) tracks 33 campaigns and their inputs. | Repeat affected runs. Keep missing historical host identities explicit. |
| S01 | Resource reporting | [Q046](#resource-reports) separates budgets, reservations and ownership. DNSCrypt and registered QUIC sockets have [separate observations](Technitium-Comparative-Matrix.md#mi-073). | Review the pairs and measure signed workloads, remaining transports and original counterparts. |
| S02 | Codec and fuzz testing | 10,000 seeded round trips cover ANAME, FWD, APP and opaque extensions. | Extend signed-message and transfer-boundary checks in S07. |
| S03 | DoT handshake | The [listener TLS campaign](../evidence/s03/LISTENER-TLS-PAIR-REVIEW.md#current-source-handshake-qualification) isolated deadline expiry and handshake success in 20 profiles across two builds. | Independently review four candidate pairs. Q037 and daemon coverage remain open. |
| S04 | Feed refresh | [Q047](#feed-configuration-and-resource-diagnostics) has two approved manual URL schedules and additional parser, enable, startup and hourly edit trials. | Review the additional schedules. Check daemon scheduling and atomic S09 edits. |
| S04 | Policy simulation | [Saved policy checks](../evidence/s04/policy-ef475e9c/README.md) identify the group, matching rule and supplied CNAME targets. | Add live attribution in S08 and operator access in S09. |
| S05 | Resolution and forwarding | The [integrated forwarder](../evidence/s05/integrated-forwarder-b142287c/build.json) passed 134 release tests. The [replay](../evidence/README.md#current-runtime-qualification) passed caller and retry deadlines and all 43 follow-ups. | All [94 deviations](../evidence/s05/COMPATIBILITY-ADJUDICATION.md) await independent review. Gather additional evidence for 47. |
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
| S15 | Release qualification | The [MI-074 build comparison](#check-074) is opt-in. CI checks [Q042 reports](../evidence/s15/q042-7212323b/README.md) under the [reference plan](../tools/perf/Q042.md). | Complete deviation review, measured decision coverage and [target-host qualification](../evidence/performance/q042-qualification-plan.json). |

## Campaign freshness

The [published replay at `d5534219`](../evidence/README.md#current-runtime-qualification) passed **32 of 33 campaigns**. The [selected reports](../evidence/README.md#selected-reports) identify the producer of each capture. The configured-route Q046 check runs separately.

[Q042 deployment qualification](../evidence/performance/q042-qualification-plan.json) remains open. The target host, independent generator, workload and absolute service limits still need approval. Shared-host measurements support diagnosis only.

| Check | Command from the repository root |
|---|---|
| Compare committed inputs with the registered baselines | `python3 -B tools/reference/evidence_freshness.py --committed-only` |
| [Replay the campaigns](../evidence/README.md#offline-verification) from a clean checkout | `python3 -B tools/reference/replay_campaigns.py --jobs 4` |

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

<a name="feed-configuration-and-resource-diagnostics"></a>

## Feed edits during refresh

[`ManagedFeed::reconfigure`](../crates/tdns-engine/src/feeds.rs#L128-L220) checks the configuration generation under the writer lock before publication. Disabling a feed hides its rules and preserves its cache. Each source has separate validators and cache files.

| Manual edit during a held download from A | Rust | [Pinned Technitium API](../evidence/s04/FEED-PUBLICATION.md#url-edits-during-a-held-download) |
|---|---|---|
| A → B | Discards the late response, preserves A’s accepted file and shows no rules for B. | Keeps A’s rules visible until completion, then overwrites A’s file with the late response. |
| A → B → A | Returns `Superseded` and discards the obsolete rules and validator. | Publishes the late response and uses its validator on the next request. |

Independent review approved only these two schedules. [MI-063](Technitium-Comparative-Matrix.md#mi-063) covers the additional Q047 trials and [remaining checks](#check-063).

## Resource reports

Enable `--resource-report` for Q046 (`S01-RESOURCE-001`). On Linux, [`SIGUSR1`](../crates/tdnsd/src/main.rs#L1079-L1091) writes a running sample to standard error. After services join, the daemon [waits up to 100 ms](../crates/tdnsd/src/main.rs#L1109-L1143) for monitored work to settle before reporting shutdown. See [MI-073](Technitium-Comparative-Matrix.md#mi-073) for paired observations and their limits.

| Record | What it measures | Limits |
|---|---|---|
| [`resource_budget version=3`](../crates/tdnsd/src/main.rs#L1245-L1256) | Phase, ingress and encrypted-client limits, request size and process RSS when available. | Per-listener ingress ownership is unavailable. RSS has no configured hard budget. |
| [`client_admission version=1`](../evidence/s03/CLIENT-FAIRNESS.md#operator-contract) | Client counts and limits. | A busy or poisoned registry reports `unavailable=true reason=busy_or_poisoned`. |
| [`native_resource_budget version=7`](../crates/tdns-resolver/src/pool.rs) | Workers, queue and flight limits, waiters, background permits, cache charges, expiry reclamations, FIFO evictions, plain retry misses, and failure entry, byte, expiry and FIFO-eviction accounting. Optional validation reuse reports aggregate entries and charges across configured native routes. | Failure charge is an admission estimate, not allocator or process RSS. Its effective byte budget is the lower of `cache_bytes` and 1 MiB. |
| [`native_persistent_cache_ownership version=1`](../crates/tdnsd/src/main.rs#L1282-L1305) | Entry and byte limits, live entries and estimated charge, separate from the native answer cache. | Disabled persistence emits no line. A busy or poisoned lock makes usage unavailable. |
| [`hickory_cache_ownership version=2`](../crates/tdns-resolver/src/pool.rs) | Recursor and Resolver instances, response and validation entries, MTL ladder entries and charges, name-server pools and retained connections. | Entry counts are approximate. Busy locks make samples unavailable. Response-cache bytes and sockets need separate measurements. |
| [`native_socket_ownership version=1`](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md) | Native UDP sockets being created or bound, established TCP streams including default DoT and DoH/2, and polled connection attempts still in progress. | Excludes managed pools. Absent native mode and other transports report unavailable. |
| [`explicit_peer_socket_ownership version=1`](../crates/tdns-resolver/src/forwarder_resources.rs) | Direct explicit-peer UDP socket creation and ownership, TCP fallback streams, and pending TCP connection attempts. | Candidate-only. Managed encrypted-pool reservations remain separate; the original has no equivalent socket-owner gauge. |
| [`dnscrypt_state_ownership version=2`](../crates/tdns-dnscrypt/src/server.rs) | Active replies, certificates, shared keys and replay entries, including logical payload bytes and keys retained by active replies. | A zero socket count for the component excludes daemon listeners. Payload bytes exclude allocator overhead and message buffers. |
| [`project_quic_socket_ownership version=1`](../evidence/material-improvements/Q046-QUIC-SOCKETS.md) | Registered UDP sockets for DoQ and DoH3 listeners and managed DoQ clients through draining. | Excludes setup before registration. Native QUIC and outbound DoH3 are unavailable. |
| [`forwarder_resource_budget version=3`](../crates/tdns-resolver/src/forwarder_resources.rs) | Active and queued work, waiters, flights, answer and failure cache charges, expiry records and omitted diagnostic counts. | Peers and views share capacity. Omitted text is discarded. |
| [`process_descriptors version=1`](../crates/tdnsd/src/main.rs#L1350-L1359) | Linux process-wide file and socket descriptor totals. `open_fds` includes the sampler’s `/proc/self/fd` handle. | No owner attribution. Failed or unsupported samples report both counts and `sampler_fd_included` as unavailable. These totals fall outside the paired comparison. |
| [`resource_unmeasured version=4`](../crates/tdnsd/src/main.rs#L1277) | Lists unconfigured RSS, socket-buffer and descriptor budgets. | Encrypted pool and DNSCrypt session residency and non-QUIC connection retirement remain unavailable. |

**Reading a sample.** Missing or busy monitors are unavailable. A measured zero requires a successful sample. Cache charges track admission and may persist at idle. [Managed reservations](../crates/tdns-transport/src/connection_pool/resources.rs#L5-L43) can include waiting callers and draining QUIC connections. Endpoint and aggregate counts overlap. Independently sampled counters cannot establish a physical socket total.

For eligible DO=1 plain UDP retries, `cache_plain_signature_misses` counts fresh entries without signature capability. `cache_plain_ttl_misses` counts expired matches. Reclaimed entries contribute to neither counter.

## Verification and acceptance

Use the [implementation evidence](../evidence/material-improvements/README.md) and [earlier implementation checks](../evidence/PLAN-HISTORY.md#improvement-verification) for commands, failed probes and build-specific results. Only a reviewed [slice acceptance record](Technitium-Rust-Architecture.md#slice-acceptance-record) closes a gate.

## Implementation status of all recommendations

**Implemented** covers the stated scope. **Partial** covers a subset or a development trial. **Planned** means the capability is still to be implemented.

| Ledger section | IDs | Implemented | Partial | Planned |
|---|---|---:|---:|---:|
| [Routing and transport](#routing-and-transport) | 001–009 | 9 | 0 | 0 |
| [ECS and validation work](#ecs-and-validation-work) | 010–020 | 11 | 0 | 0 |
| [Resolution and cache](#resolution-and-cache) | 021–039 | 17 | 2 | 0 |
| [DNSSEC and encrypted transport](#dnssec-and-encrypted-transport) | 040–050 | 9 | 2 | 0 |
| [Authority, filtering and operations](#authority-filtering-and-operations) | 051–065 | 3 | 5 | 7 |
| [Transport, forwarding and resource follow-up](#transport-forwarding-and-resource-follow-up) | 066–074 | 9 | 0 | 0 |
| **Total** | **74** | **58** | **9** | **7** |

## Exhaustive comparative-matrix recommendation ledger

Select a task for its evidence in the [comparative matrix](Technitium-Comparative-Matrix.md). The IDs identify [behaviour questions](Technitium-Rust-Behaviour-Questions.tsv), cases and [deviations](Technitium-Rust-Compatibility-Deviations.tsv). MI-073 covers the [resource reports](#resource-reports).

### Routing and transport

| ID | Status | Task and evidence | Questions, cases and deviations | Remaining work |
|---|---|---|---|---|
| `MI-001` | Implemented | <a name="check-001"></a>[Authority views](Technitium-Comparative-Matrix.md#mi-001) | `Q048`<br>`S06-LOCAL-001`<br>`S06-LOCAL-002`<br>`S06-PUBLISH-001` | Vary destination, client and ECS independently. Compare namespace, recursive work and publication across transports. |
| `MI-002` | Implemented | <a name="check-002"></a>[DoT pool lifetime](Technitium-Comparative-Matrix.md#mi-002) | `S03-POOL-LIFECYCLE-001`<br>`S05-DOT-REUSE` | Rotate source and trust under load. Compare handshakes, open sockets and p99 with equal connection limits. |
| `MI-003` | Implemented | <a name="check-003"></a>[DoH/2 reuse](Technitium-Comparative-Matrix.md#mi-003) | `S05-FORWARD-003`<br>`Q033`<br>`S05-DOH-REUSE` | Review the upstream DO difference and confirm the corrected POST count across other close boundaries. Compare conditional and named FIN, HTTP/1.1, reset and trust reload with Technitium. Measure latency, cross-view reuse, ECS and [unclassified receives](../evidence/s05/DOH-CONNECTION-PROFILE.md#interrupted-udp-observations). |
| `MI-004` | Implemented | <a name="check-004"></a>[DoQ isolation](Technitium-Comparative-Matrix.md#mi-004) | `S05-FORWARD-005`<br>`S05-DOQ-SESSION-ISOLATION` | Rotate trust with one slot. Count draining sessions, refused streams, duplicate sends and cross-view reuse. |
| `MI-005` | Implemented | <a name="check-005"></a>[HTTP Age](Technitium-Comparative-Matrix.md#mi-005) | `S03-NATIVE-DOH-AGE`<br>`S05-FORWARD-002`<br>`S05-DOH-AGE` | Match native observations with Technitium. Compare positive and negative expiry on a reused HTTP/2 session. |
| `MI-006` | Implemented | <a name="check-006"></a>[UDP encoding](Technitium-Comparative-Matrix.md#mi-006) | `S03-UDP-002`<br>`Q021`<br>`S03-UDP-001` | Review 27 EDE-priority and two no-EDNS glue differences. Extend [signed encoder tests](../evidence/s03/udp-boundaries/DNSSEC-REGRESSIONS.md) to S07 transfers. |
| `MI-007` | Implemented | <a name="check-007"></a>[Forwarder recovery](Technitium-Comparative-Matrix.md#mi-007) | `S05-FAILURE-001`<br>`S05-FORWARD-002` | Match load and measure sends, recovery time and p99. |
| `MI-008` | Implemented | <a name="check-008"></a>[Client fairness](Technitium-Comparative-Matrix.md#mi-008) | `S03-CLIENT-FAIRNESS-001`<br>`S05-ADMISSION-001`<br>`S05-ADMISSION-002`<br>`S03-CLIENT-FAIRNESS` | Obtain a matched Technitium observation or review the evidence gap. Measure admission and cancellation decision pairs. Keep the deviation pending independent review. |
| `MI-009` | Implemented | <a name="check-009"></a>[Waiter cancellation](Technitium-Comparative-Matrix.md#mi-009) | `S05-WAITER-CAP`<br>`S05-ADMISSION-002`<br>`S05-SHARING-002` | Distinguish immediate TCP FIN from deadline expiry. |

### ECS and validation work

| ID | Status | Task and evidence | Questions, cases and deviations | Remaining work |
|---|---|---|---|---|
| `MI-010` | Implemented | <a name="check-010"></a>[Overlapping ECS scopes](Technitium-Comparative-Matrix.md#mi-010) | `S05-ECS-001`<br>`S05-ECS-LONGEST` | Hold both requests at the peer, release the broad answer first and check selection across views during refresh. |
| `MI-011` | Implemented | <a name="check-011"></a>[Exact ECS sources](Technitium-Comparative-Matrix.md#mi-011) | `S05-ECS-EXACT` | Review the extra fetch and selected scope through expiry. |
| `MI-012` | Implemented | <a name="check-012"></a>[AD without DO](Technitium-Comparative-Matrix.md#mi-012) | `S05-ECS-AD-REQUEST` | Test cold requests, checking-disabled reads and invalid proofs. |
| `MI-013` | Implemented | <a name="check-013"></a>[Broad scope expiry](Technitium-Comparative-Matrix.md#mi-013) | `S05-ECS-001`<br>`S05-ECS-EXPIRED` | Enable stale serving and change views during refresh. |
| `MI-014` | Implemented | <a name="check-014"></a>[Explicit source zero](Technitium-Comparative-Matrix.md#mi-014) | `S05-ECS-ZERO-COLLISION` | Vary priming order and expiry independently per view. |
| `MI-015` | Implemented | <a name="check-015"></a>[Signed zero cap](Technitium-Comparative-Matrix.md#mi-015) | `S05-NATIVE-ECS-CAP0` | Expire scoped and unscoped entries during reload. |
| `MI-016` | Implemented | <a name="check-016"></a>[Private client identity](Technitium-Comparative-Matrix.md#mi-016) | `S05-ECS-001` | Check disclosure and reuse after configuration changes. |
| `MI-017` | Implemented | <a name="check-017"></a>[Public ECS cost](Technitium-Comparative-Matrix.md#mi-017) | `S05-ECS-VALIDATION-WORK` | Hold partitioning fixed and count leaf, DS and DNSKEY work. |
| `MI-018` | Implemented | <a name="check-018"></a>[ECS inference and caps](Technitium-Comparative-Matrix.md#mi-018) | `S05-NATIVE-ECS-INFER-SPECIAL`<br>`S05-ECS-CAP-REPLY`<br>`S05-ECS-V6-CAP-REPLY` | Vary the trusted proxy and supplied public subnet independently. Check the upstream address, cache key and cold and warm echoes in both IP families. |
| `MI-019` | Implemented | <a name="check-019"></a>[Validation reuse](Technitium-Comparative-Matrix.md#mi-019) | `S05-ECS-VALIDATION-WORK` | Repeat overlap trials with reuse enabled and disabled. |
| `MI-020` | Implemented | <a name="check-020"></a>[Native zero cap](Technitium-Comparative-Matrix.md#mi-020) | `S05-ECS-001`<br>`S05-NATIVE-ECS-CAP0` | Observe unsigned cache entries through route reload. |

### Resolution and cache

| ID | Status | Task and evidence | Questions, cases and deviations | Remaining work |
|---|---|---|---|---|
| `MI-021` | Implemented | <a name="check-021"></a>[Unsolicited ECS](Technitium-Comparative-Matrix.md#mi-021) | `S05-ECS-001`<br>`S05-ECS-UNSOLICITED` | Review rejection, failure caching and recovery across clients. |
| `MI-022` | Implemented | <a name="check-022"></a>[Minimised NXDOMAIN](Technitium-Comparative-Matrix.md#mi-022) | `S05-NEG-MINIMIZED-001` | Compare adjacent reads and duplicate cold NS work. |
| `MI-023` | Implemented | <a name="check-023"></a>[Plain retry](Technitium-Comparative-Matrix.md#mi-023) | `S05-FAILURE-001` | Review capability and expiry misses under cache pressure. |
| `MI-024` | Implemented | <a name="check-024"></a>[Malformed EDE](Technitium-Comparative-Matrix.md#mi-024) | `S05-POS-EDE-ADMISSION` | Check BlockedCache differences and stale refresh. |
| `MI-025` | Implemented | <a name="check-025"></a>[Ordered EDE options](Technitium-Comparative-Matrix.md#mi-025) | [`S03-EDE-OPTIONS-COMPACT-VALID`](../evidence/s03/current/EDE-OPTIONS.md) | Refresh the compiled decision mapping for both option orders. |
| `MI-026` | Implemented | <a name="check-026"></a>[Oversized diagnostics](Technitium-Comparative-Matrix.md#mi-026) | `S05-FORWARD-002`<br>`S05-MULTI-EDE-BOUND` | Reverse peer order at and around the message limit. |
| `MI-027` | Implemented | <a name="check-027"></a>[SOA ownership](Technitium-Comparative-Matrix.md#mi-027) | `S05-STALE-001`<br>`S05-NEG-ADMISSION` | Repeat competing negative publications on other routes. |
| `MI-028` | Implemented | <a name="check-028"></a>[ECS lookup cost](Technitium-Comparative-Matrix.md#mi-028) | `S05-ECS-001` | Measure representative scope counts, hit rates and churn under target load. Compare memory and tail latency and obtain independent review. |
| `MI-029` | Implemented | <a name="check-029"></a>[Expired entry reclamation](Technitium-Comparative-Matrix.md#mi-029) | `S05-CACHE-MAINTENANCE-001`<br>`S05-NATIVE-EXPIRED-EVICTION` | Repeat under sustained production-scale byte pressure. Measure CPU, memory, expiry reclamations and FIFO evictions. Review decision coverage. |
| `MI-030` | Implemented | <a name="check-030"></a>[Hot answers](Technitium-Comparative-Matrix.md#mi-030) | `S05-CACHE-ADMISSION-001` | Measure churn and contention before changing FIFO. |
| `MI-031` | Implemented | <a name="check-031"></a>[Stale TTL](Technitium-Comparative-Matrix.md#mi-031) | `S05-STALE-REPLY-TTL`<br>`Q027` | Review the default, upper bound and downstream recovery. |
| `MI-032` | Implemented | <a name="check-032"></a>[Signature expiry](Technitium-Comparative-Matrix.md#mi-032) | `S05-STALE-001`<br>`S05-STALE-002` | Repeat outage and reconfiguration with a downstream cache. |
| `MI-033` | Implemented | <a name="check-033"></a>[Incomplete refresh](Technitium-Comparative-Matrix.md#mi-033) | `S05-STALE-002` | Vary ECS scopes and review empty NOERROR replacement. |
| `MI-034` | Implemented | <a name="check-034"></a>[Signed zero TTL](Technitium-Comparative-Matrix.md#mi-034) | `S05-STALE-002`<br>`S05-ECS-001`<br>`S05-STALE-ZERO-DENIAL` | Check two views and downstream retries. |
| `MI-035` | Implemented | <a name="check-035"></a>[Contradictory denial](Technitium-Comparative-Matrix.md#mi-035) | `S05-NEGATIVE-SEMANTIC`<br>`S05-VALIDATION-002` | Review checked, checking-disabled and repeated checked reads. |
| `MI-036` | Implemented | <a name="check-036"></a>[Exact expiration](Technitium-Comparative-Matrix.md#mi-036) | `Q040`<br>`S05-VALIDATION-002` | Separate fresh equality from cached and stale expiry. |
| `MI-037` | Partial | <a name="check-037"></a>[Denial synthesis](Technitium-Comparative-Matrix.md#mi-037) | `Q040`<br>`S05-VALIDATION-002` | Review the DS-cut EDE and cold exchange differences. Close the [seven Q040 gaps](../evidence/s05/RFC8198-REVIEW.md#remaining-scope-gaps) before considering bounded RFC 8198 synthesis. |
| `MI-038` | Implemented | <a name="check-038"></a>[Validation lifetime](Technitium-Comparative-Matrix.md#mi-038) | `S05-VALIDATION-TTL-CAP`<br>`Q040` | Match entry and byte limits and force eviction on both resolvers. Compare remaining data, signature and proof lifetimes. |
| `MI-039` | Partial | <a name="check-039"></a>[Persistent cache](Technitium-Comparative-Matrix.md#mi-039) | `S05-CACHE-PERSISTENCE-001` | Test AAAA restore with NODATA, TCP and daemon crash recovery. Compare the supported subset with Knot Resolver and Technitium, decide which other cache owners need persistence and obtain independent review. |

### DNSSEC and encrypted transport

| ID | Status | Task and evidence | Questions, cases and deviations | Remaining work |
|---|---|---|---|---|
| `MI-040` | Implemented | <a name="check-040"></a>[Algorithms 18 and 19](Technitium-Comparative-Matrix.md#mi-040) | `S05-PQ-DNSSEC-001`<br>`S05-PQ-DNSSEC-002` | Repeat original comparisons with invalid proofs and named anchors. |
| `MI-041` | Partial | <a name="check-041"></a>[Algorithm 18 signing](Technitium-Comparative-Matrix.md#mi-041) | `S05-PQ-DNSSEC-001`<br>`S10-RECOVERY-001` | S10 must test online signing and presigned import. |
| `MI-042` | Implemented | <a name="check-042"></a>[Independent validators](Technitium-Comparative-Matrix.md#mi-042) | `S05-PQ-DNSSEC-001`<br>`S05-PQ-DNSSEC-002` | Match BIND resolution paths and cross-zone transitions. |
| `MI-043` | Implemented | <a name="check-043"></a>[Advertised PQ policy](Technitium-Comparative-Matrix.md#mi-043) | `S05-PQ-DNSSEC-002` | Compare strict and ordinary views through DS changes. |
| `MI-044` | Implemented | <a name="check-044"></a>[DNSKEY reuse](Technitium-Comparative-Matrix.md#mi-044) | `S05-PQ-DNSSEC-001`<br>`S05-DNSKEY-REUSE` | Count original key requests on the BIND rollover schedule. |
| `MI-045` | Implemented | <a name="check-045"></a>[Parent DS changes](Technitium-Comparative-Matrix.md#mi-045) | `S05-PQ-DNSSEC-002` | Distinguish cached answers from cached failures in diagnostics. |
| `MI-046` | Implemented | <a name="check-046"></a>[Compact MTL proofs](Technitium-Comparative-Matrix.md#mi-046) | `S05-PQ-DNSSEC-002` | Validate downstream over native DoH through key changes. |
| `MI-047` | Implemented | <a name="check-047"></a>[MTL rollover](Technitium-Comparative-Matrix.md#mi-047) | `S05-PQ-DNSSEC-002` | Repeat six publications with a downstream validator. |
| `MI-048` | Implemented | <a name="check-048"></a>[Hybrid TLS](Technitium-Comparative-Matrix.md#mi-048) | `S03-PQ-TLS-005` | Verify group reporting, refusals and certificate rotation. |
| `MI-049` | Implemented | <a name="check-049"></a>[Encrypted padding](Technitium-Comparative-Matrix.md#mi-049) | `S05-FORWARD-004` | Map the independent query and reply conditions. |
| `MI-050` | Partial | <a name="check-050"></a>[TLS first flight](Technitium-Comparative-Matrix.md#mi-050) | [`S03-PQ-TLS-006`](../evidence/s03/TLS-FIRST-FLIGHT.md) | Repeat mixed-share trials when rustls exposes server selection. |

### Authority, filtering and operations

| ID | Status | Task and evidence | Questions, cases and deviations | Remaining work |
|---|---|---|---|---|
| `MI-051` | Implemented | <a name="check-051"></a>[Private record types](Technitium-Comparative-Matrix.md#mi-051) | `S07-XFR-001`<br>[`S02-RR-ANAME-001`](../evidence/s02/private-records/records.tsv) | Extend S02 codec checks to S07 transfer round trips. |
| `MI-052` | Implemented | <a name="check-052"></a>[Online zone approval](Technitium-Comparative-Matrix.md#mi-052) | `Q049`<br>`S06-PUBLISH-001`<br>`S06-PUBLISH-002` | Compare abandoned previews, stale approvals and disconnects. |
| `MI-053` | Planned | <a name="check-053"></a>[Secondary expiry](Technitium-Comparative-Matrix.md#mi-053) | `S07-REFRESH-002` | Persist the expiry deadline. Set the retry floor above the remaining lifetime, interrupt the primary and restart. Record the next attempt and when answers stop. |
| `MI-054` | Planned | <a name="check-054"></a>[RRset API](Technitium-Comparative-Matrix.md#mi-054) | `S09-API-005` | Distinguish omitted TTL from zero. Compare duplicate updates and partial failures against v15, including publication and serial changes. |
| `MI-055` | Planned | <a name="check-055"></a>[Key retirement](Technitium-Comparative-Matrix.md#mi-055) | `S10-RECOVERY-001` | Delay the parent DS update across restart. Verify the old chain and keep recovered keys inactive until authorised. |
| `MI-056` | Implemented | <a name="check-056"></a>[Empty feed downloads](Technitium-Comparative-Matrix.md#mi-056) | `S04-LISTS-001`<br>`Q022`<br>`S04-LISTS-002`<br>`S04-LAST-VALID`<br>`S04-COLD-RETRY`<br>`S04-FEED-STATUS` | Compare per-feed check times, cold retries and retained rules across restart and concurrent edits. |
| `MI-057` | Partial | <a name="check-057"></a>[Rule explanation](Technitium-Comparative-Matrix.md#mi-057) | `S04-EXPLAIN-001`<br>`S04-EXPLAIN-002`<br>`Q023` | Review live rule attribution and repeat disclosure and redaction checks in S08. |
| `MI-058` | Partial | <a name="check-058"></a>[Dispatch explanation](Technitium-Comparative-Matrix.md#mi-058) | `S04-IMPACT-002`<br>`S08-ORIGIN-001`<br>`S08-ORIGIN-002`<br>`Q024` | Explain the extra cold queries across route boundaries. Add request-level route, cache and origin attribution in S08. |
| `MI-059` | Partial | <a name="check-059"></a>[Installed service](Technitium-Comparative-Matrix.md#mi-059) | [`S14-PACKAGE-001`](../packaging/linux/README.md) | Repeat on booted x86-64 and ARM64 hosts in S14. |
| `MI-060` | Planned | <a name="check-060"></a>[Block attribution](Technitium-Comparative-Matrix.md#mi-060) | `S08-ORIGIN-001`<br>`S08-ORIGIN-002`<br>`Q028` | Distinguish local blocks from identical peer answers and identify the blocked name in a CNAME chain. |
| `MI-061` | Partial | <a name="check-061"></a>[Partial edits](Technitium-Comparative-Matrix.md#mi-061) | `S09-REVERT-002` | S09 must roll back a listener change when the port is occupied. |
| `MI-062` | Planned | <a name="check-062"></a>[Lease-owned DNS](Technitium-Comparative-Matrix.md#mi-062) | `S11-RESERVATION-002`<br>`Q032` | S11 must preserve static owners through lease expiry. |
| `MI-063` | Partial | <a name="check-063"></a>[Concurrent feed edits](Technitium-Comparative-Matrix.md#mi-063) | `Q047`<br>`S04-LISTS-001`<br>`S04-FEED-CONFIG-GENERATION` | Review parser, enable, ABA, no-op and automatic overlap trials. Compare the Rust daemon scheduler and API, including S09 group edits, feed removal and durable transactions. |
| `MI-064` | Planned | <a name="check-064"></a>[Private query history](Technitium-Comparative-Matrix.md#mi-064) | `S08-ORIGIN-001`<br>`S08-ORIGIN-002` | Change privacy settings and add queries between pages. Check retention, redaction, byte limits, dropped events and DNS availability at capacity. |
| `MI-065` | Planned | <a name="check-065"></a>[Setting provenance](Technitium-Comparative-Matrix.md#mi-065) | `S09-REVERT-001`<br>`S09-REVERT-002` | Explain read-only settings and activation requirements. Verify denied edits, read-back and rollback while preserving the v15 response contract. |

### Transport, forwarding and resource follow-up

| ID | Status | Task and evidence | Questions, cases and deviations | Remaining work |
|---|---|---|---|---|
| `MI-066` | Implemented | <a name="check-066"></a>[Scoped UDP replies](Technitium-Comparative-Matrix.md#mi-066) | `Q045`<br>`S03-UDP-LINK-LOCAL`<br>`S03-UDP-DEST-001`<br>`S03-UDP-DEST-002` | Independently review D01–D03 and reconcile compiled, source-only and unsupported paths with the release inventory. Keep endpoint approval separate from MC/DC. |
| `MI-067` | Implemented | <a name="check-067"></a>[Forwarding index](Technitium-Comparative-Matrix.md#mi-067) | `S05-MULTI-CAP` | Repeat the 63/64/65 boundary under sustained competing traffic on a dedicated host. Measure fairness and recovery before changing either limit. |
| `MI-068` | Implemented | <a name="check-068"></a>[Warm-cache reads](Technitium-Comparative-Matrix.md#mi-068) | `S15-IO-001`<br>`Q042` | Qualify Q042 target loads independently of loopback cache hits. |
| `MI-069` | Implemented | <a name="check-069"></a>[Bounded SIEVE](Technitium-Comparative-Matrix.md#mi-069) | `S05-CACHE-ADMISSION-001` | Measure queued callers and review victim order under pressure. |
| `MI-070` | Implemented | <a name="check-070"></a>[Question backoff](Technitium-Comparative-Matrix.md#mi-070) | `S05-FAILURE-001`<br>`S05-FORWARD-002` | Match post-send timeouts, cancellation and recovery. |
| `MI-071` | Implemented | <a name="check-071"></a>[Shared lookups](Technitium-Comparative-Matrix.md#mi-071) | `S05-SHARING-001`<br>`S05-MULTI-SHARE-STRICT`<br>`S05-FORWARD-002` | Review opaque EDNS separation, compare signed requests and measure EDE timing for a shared waiter near its deadline. |
| `MI-072` | Implemented | <a name="check-072"></a>[DoH response caching](Technitium-Comparative-Matrix.md#mi-072) | `S03-DOH-001`<br>`S03-DOH-NO-STORE`<br>`S03-DOH-002` | Measure a deployed intermediary with daemon-configured views. Check both success and REFUSED for the same URL. |
| `MI-073` | Implemented | <a name="check-073"></a>[Resource ownership](Technitium-Comparative-Matrix.md#mi-073) | `Q046`<br>`S01-RESOURCE-001`<br>`S01-RESOURCE-NATIVE-REPEAT`<br>`S01-RESOURCE-NATIVE-SOCKETS`<br>`S01-RESOURCE-DNSCRYPT-LIFECYCLE`<br>`S01-RESOURCE-QUIC-001` | Independently review the current-source configured-route, native-socket and forwarder-monitor candidate evidence. The configured-route schema-7 pair was recaptured at `49bf250a`; it includes the bounded native failure-cache accounting and passes its verifier against both retained original cohorts. The release shutdown map observes both outcomes for general resolver work and native upstream sockets; the supplemental capture observes both forwarder-monitor and deadline outcomes with active work. These observations receive no MC/DC credit until review. The daemon-only map has no counters for the internal native snapshot conditions. The [current integrated all-crate profile](../evidence/material-improvements/q046-native-quiescence-integrated.json) was captured at `43b2986d` and maps five cases to one resolver occurrence. Raw-profile replay passes and rejects nine tampering controls, including mapper-digest and compiled-function-count mutations. The clean-snapshot campaign passed at `4db76ecb` with unchanged inputs; its [replay record](../evidence/material-improvements/replay-q046-native-snapshot-4db76ecb.json) reports no changed, uncommitted or missing campaign inputs. The earlier `445ea220` record remains archived. LLVM emitted no MC/DC records, so the three candidate pairs receive no coverage credit pending independent review. Independently review those pairs and map remaining resource-quiescence occurrences. Capture independent QUIC lifecycle pairs and original counterparts. Measure signed-cache residency, opaque native QUIC, outbound DoH3 and remaining explicit-peer paths. |
| `MI-074` | Implemented | <a name="check-074"></a>[Daemon allocator and fat LTO](Technitium-Comparative-Matrix.md#mi-074) | `Q042`<br>`S15-IO-001` | Compare the [six builds](../tools/perf/Q042.md#compare-allocator-and-lto-builds) on a reserved host. Persistent DoH/2 and DoH/3 timings and the optional [Callgrind instruction diagnostic](../tools/perf/Q042.md#callgrind-instruction-attribution) remain separate from native UDP timing. The [current Callgrind report](../evidence/s15/allocator-lto-d4377384/README.md#callgrind-instruction-attribution) does not give a basis to relax low-load or post-idle p99, loss, CPU or memory-recovery gates. |
