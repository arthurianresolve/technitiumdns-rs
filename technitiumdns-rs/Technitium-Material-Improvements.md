# Material improvements and open checks

[Campaign freshness](#campaign-freshness) · [Authority views](#authority-views) · [Online review](#online-authority-review) · [Feed edits](#feed-configuration-and-resource-diagnostics) · [Resource reports](#resource-reports) · [Recommendation ledger](#exhaustive-comparative-matrix-recommendation-ledger)

**S01 and S03–S06 remain open.** Complete the [integrated S05/S06 review](Technitium-Rust-Architecture.md#s05-verification-and-s06-handoff) before advancing to S07. The [slice gates](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) distinguish comparison results from acceptance.

The 18 work items below cover all 16 slices. The [ledger](#exhaustive-comparative-matrix-recommendation-ledger) tracks 73 items individually, covering 72 comparative tasks and the Q046 resource report.

| Slice | Work | Evidence or implementation | Remaining work |
|---|---|---|---|
| S00 | Campaign freshness | The [registry](../evidence/campaign-inputs.json) tracks 29 campaigns and their inputs. | Repeat affected runs. Keep missing historical host identities explicit. |
| S01 | Resource reporting | [Q046](#resource-reports) distinguishes limits, ownership and missing samples; [native UDP/TCP ownership](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md) now includes default DoT/DoH2 streams. | Review the new scope and account for remaining Hickory cache/pool residency, DNSCrypt/QUIC and explicit-peer non-pool owners. |
| S02 | Expand codec property testing and fuzzing | A deterministic 10,000-example test checks ANAME, FWD and APP fields and opaque extensions through decode and re-encode. | Independent signed-message and transfer-boundary extensions belong to S07. Existing bounded fuzz targets remain available. |
| S03 | DoT handshake | The [listener TLS campaign](../evidence/s03/LISTENER-TLS-PAIR-REVIEW.md#current-source-handshake-qualification) isolated deadline expiry and handshake success in 20 profiles across two builds. | Independently review four candidate pairs. Q037 and daemon coverage remain open. |
| S04 | Feed refresh | [Q047](#feed-configuration-and-resource-diagnostics) rejects obsolete downloads after edits. | Review concurrent edits and add atomic group and configuration changes in S09. |
| S04 | Policy simulation | [Saved policy checks](../evidence/s04/policy-ef475e9c/README.md) identify the group, matching rule and supplied CNAME targets. | Add live attribution in S08 and operator access in S09. |
| S05 | Resolution and forwarding | The [integrated replay](../evidence/s05/integrated-forwarder-c1ee97d7/README.md) covered signed ECS, denial, cache and retry paths. | Requalify stale inputs and resolve the [comparison differences](../evidence/s05/COMPATIBILITY-ADJUDICATION.md). |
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

| Revision and scope | Result | What it establishes |
|---|---|---|
| [Full replay at `889f6ffc`](../evidence/material-improvements/replay-889f6ffc.json) | All 29 registry entries ran in a clean snapshot. Twenty-six checkers rejected retained source or producer fingerprints; S05 follow-ups had one pass and 42 stale captures with archive checks passing; Q042 shared-host history passed unchanged; Q042 target-host qualification remained unqualified with six missing input groups. | No campaign baseline advanced. Input freshness at `572efac9` remains 28 of 29 requiring requalification and one unchanged. Commits after `889f6ffc` only update evidence documents and do not change registered campaign inputs. |
| [DoH reset/trust schedules at `4dfe8d36`](../evidence/s05/DOH-CONNECTION-PROFILE.md#post-resets-and-same-endpoint-trust-rotation) | Four process schedules passed 80 fixed-artifact executions. The wider DoH filter passed 12 tests; all 1,220 default workspace tests, build, all-target Clippy and formatting passed. Q046's scoped-source verifier and five regressions pass. | Candidate full-POST/incomplete-body reset retirement, same-endpoint CA reload and queued reauthentication under one endpoint slot. Earlier request-write/reset boundaries, TLS resumption/native variants, original counts, matched load, integrated replay and independent review remain open. No campaign baseline advances. |
| [Daemon DoH lifecycle at `9ca2dcd5`](../evidence/s05/DOH-CONNECTION-PROFILE.md#live-daemon-disconnect-reconnect-and-reload) | Four process schedules passed 20 fixed-artifact executions each. All 1,215 default workspace tests, build, all-target Clippy and formatting passed. Q046's scoped source check remains valid. | Candidate disconnect sharing, idle-close replacement, held reload and queued recovery under one-connection endpoint limits. Original counts, remaining reset/trust races, matched load, integrated replay and independent review remain open. No campaign baseline advances. |
| [Live DoH lifecycle at `a8413e1b`](../evidence/s05/DOH-CONNECTION-PROFILE.md#live-cancellation-and-peer-idle-close) | Forty physical cancellation/idle-GOAWAY trials passed across 20 independent test executions. All 1,209 workspace tests, build, all-target Clippy and formatting passed. Two fresh Q046 captures retain 13 mappings, 42 checkpoints and 43 candidate plus 14 original controls. | Current candidate pool regression and Q046 source binding. Pinned-original DoH counts, daemon races, matched load, independent review and 28 registered campaign requalifications remain open. No campaign baseline advances. |
| [Native follow-up refresh at `c2d4fbab`](../evidence/s05/native-source-c2d4fbab/README.md) | All 19 native schedules, paired unsolicited ECS and signed-negative validation passed fresh capture and local source-bound checks. All 50 normalized publications matched producer digests; signed-negative inputs rejected ten controls. | The zero-cap and DNSKEY-reuse follow-ups now pass their reconciled contracts. Two signed-negative peer-work differences, independent review and registered campaign requalification remain open; no campaign baseline advances. |
| [Full replay at `5e86237f`](../evidence/material-improvements/replay-5e86237f.json) | Five campaigns passed; 22 rejected stale bindings; S05 had one pass and 42 stale captures with passing archive checks; Q042 target qualification lacks six input groups. | Four actually replayed current-source baselines advance. Other campaigns, independent review, MC/DC and slice acceptance remain open. |
| [Scoped replay at `c2d4fbab`](../evidence/material-improvements/replay-c2d4fbab.json) | All four campaigns that passed at `5e86237f` rejected retained producer/runtime source fingerprints after MI-067. Current focused regressions at `929920d1` passed 16 multi-target, 6 adaptive-forwarding and 62 forwarding-config tests. | No campaign baseline advanced. These are provenance failures rather than observed response mismatches; 28 of 29 registered campaigns still need requalification and Q042 target-host inputs remain incomplete. |
| [Full replay at `e50e693f`](../evidence/material-improvements/replay-e50e693f.json) | All 29 registry entries ran from a clean snapshot. Only unchanged Q042 shared-host history passed; 26 checkers rejected retained runtime or producer fingerprints, S05 follow-ups remained stale, and Q042 target qualification was unqualified. | No baseline advanced. At the same tip, 28 campaign inputs remain stale and six Q042 target-host groups are missing. These are provenance and qualification gaps, not measured response mismatches. |
| [Full replay at `006b7133`](../evidence/material-improvements/replay-006b7133.json) | All 29 registry entries ran on the clean merged dev tip with the MI-067 cap-boundary tests present. Only unchanged Q042 shared-host history passed; 26 checkers rejected retained fingerprints, S05 follow-ups remained stale, and Q042 target qualification was unqualified. | No baseline advanced. At the same tip, 28 campaign inputs remain stale and six Q042 target-host groups are missing. These are provenance and qualification gaps, not measured response mismatches. |
| [Response-margin runtime and captures](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay) | 102 daemon integration tests, 21 focused forwarding regressions, current native cache/route verifier chains and 19 checker tests passed. DNSCrypt capture and independent rebuild passed. Eighteen further native pairs and signed ECS passed; two follow-ups failed. | Source-bound results retain separate scope. Corrected full-registry replay, independent review and acceptance remain open. |
| [`c05032b7` forwarding regressions and `3c367b81` qualification](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay) | Six reload, fourteen health and one distinct-EDNS sharing regressions passed. The health checker and ten evidence controls passed; only its regression baseline advanced. | Current candidate-regression evidence; no original comparison, matched-load or independent-review credit. Twenty-six campaigns remain to requalify. |
| [`532ac03a` native route capture and `f08c3edf` qualification](../evidence/s05/native-route-pairs-532ac03a/README.md) | Both cap-zero and unsolicited ECS pairs and 360 minimized-denial replies passed. The focused registered replay and all seven checker tests passed; only this campaign baseline advanced. | Current source and mutation controls are requalified for S05-ECS-001 and S05-NEG-MINIMIZED-001. Twenty-seven campaigns remain stale; original cold client-echo review and slice acceptance stay open. |
| [`9b8eed2e` Q046 recapture](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md#previous-capture-at-9b8eed2e) | Two isolated schema-4 captures pass current-source verification at `c2d4fbab` with 13 mappings, 42 owner checkpoints, and 43 candidate plus 14 original controls rejected. Both candidate deadlines match the captured original's 10,000 ms iterative schedule. | The original's production defaults and equivalent native-owner gauges were not captured. Remaining transport/cache owners, MC/DC, independent owner review and S01 acceptance remain open. This historical Q046 pair is superseded by the scoped pair at `2254d3c6`. Original defaults, equivalent original owner gauges, remaining transport/cache owners, MC/DC, independent review and S01 acceptance remain open. |
| [`6cc28344` historical Q046 and shared-waiter qualification](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md#current-capture-at-6cc28344) | Two isolated schema-4 captures passed source verification with 13 mappings, 42 owner checkpoints, and 43 candidate plus 14 original controls rejected. Both candidate deadlines matched the captured original's 10,000 ms iterative schedule. The shared-waiter fix passed 1 process, 5 multi-target, 4 admission, 2 encrypted-sharing, 1 helper, and 7 transport-counter tests. The full locked Rust 1.99.1 workspace suite passed at reconciled merge `c804cb28`. | This historical pair predates the MI-067 mask-safety correction. The `9b8eed2e` pair above supersedes its source binding. Original production defaults and EDE completion timing were not observed. Owner review and S01 acceptance remain open. |
| [`fe9cc279` earlier Q046 and workspace checks](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md#hosted-suite-follow-up) | The schema-4 Q046 pair passed current-source verification with 13 mappings, 42 checkpoints, and 43 candidate plus 14 original controls rejected. The hosted default workspace suite passed 1,202 tests; 28 of 29 campaign inputs required requalification. | Focused Q046 and workspace results did not replace registered campaign replay. Native owner gauges remain candidate-only; independent review and S01 acceptance remain open. |
| [`efee20a1` native ownership and focused checks](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md) | The new runtime counters passed resolver/daemon/pool regressions and all 21 focused MI checks. Q046 at `7cf91d8e` retains 13 mappings and rejects 43 candidate plus 14 original controls. | Native socket gauges are candidate-only. This production change reopens affected earlier campaign qualification; no baseline or independent-review decision is advanced. |
| [`143fba4d` replay](../evidence/material-improvements/replay-143fba4d.json) | Three of 29 passed. Twenty-four rejected an earlier runtime. One S05 check passed and 42 passed archive controls only. Q042 deployment remains unqualified. | The [native route pairs](../evidence/s05/native-route-pairs-90c79f6e/README.md), adaptive health and shared-host Q042 history passed. The Q046 tests changed the pinned `crates` tree. |
| [`5b3e8045` replay](../evidence/material-improvements/replay-5b3e8045.json) | On the `c1ee97d7` runtime, 27 of 29 passed. S05 had 24 passes and 19 stale reports. Q042 lacked six target input groups. | The [nine signed comparisons](../evidence/s05/signed-original-e2446ad6/README.md) passed on that build. Their signature, lifetime and upstream DO differences still need review. |
| [`47a34919` focused checks](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay) | The repeat passed all 21 locked candidate regressions after the Q046 assertion and documentation changes. MI-067 covered six reload tests, MI-070 covered 14 health tests and MI-071 covered distinct EDNS options. | Earlier runs at `881ed37d` and `a6c4c725` covered the same cases. Original-server comparisons and independent review remain open. |
| [`0901609b` focused refresh](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay) | Q046's paired checker passed; MI-067 passed 6/6, MI-070 passed 14/14 and MI-071 passed 1/1 candidate regressions. At that revision all 29 registered campaigns required requalification. | These focused records do not update the campaign baselines or close original-server, performance, review, coverage or acceptance work. MI-066 and MI-068 still used earlier runs at that revision. |
| [`915bc8ff` replay](../evidence/material-improvements/replay-915bc8ff.json) | Q042 history passed. Twenty-six campaigns rejected older sources, 42 S05 checks need new observations and Q042 deployment remains unqualified. | The [checkpoint](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay) distinguishes current results from archived controls. |
| [`5769b4bf` replay](../evidence/material-improvements/replay-5769b4bf.json) | Five of 29 passed. Twenty-three checks stopped on source mismatches. Q042 deployment remained unqualified. | The passes covered integrated forwarding, denial handoff, insecure-child completion, adaptive health and shared-host Q042 history. |
| [`9998cac5` input check](https://github.com/arthurianresolve/technitiumdns-rs/commit/9998cac53890c91d109c4ce7695b77b960cb974e) | Only shared-host Q042 history had unchanged inputs. The other 28 campaigns require requalification. | Changes to the [transport source comments](https://github.com/arthurianresolve/technitiumdns-rs/commit/30c89937d84561ac3f144023f2e3df837ae177a6) affect 27 campaigns. The Q042 deployment plan has separate input changes. This check compares inputs only. |
| Separate Q045 and Q046 checks | The [Q045 two-interface runs](../evidence/s03/multi-interface-udp/README.md#requalification-at-c1ee97d7) at `c1ee97d7` preserved all 16 queried endpoints. The [Q046 schema-4 pair](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md#previous-capture-at-9b8eed2e) at `9b8eed2e` retains 13 mappings, checks 42 owner checkpoints, and rejects 43 candidate plus 14 original controls. | These comparisons reuse retained Technitium observations and sit outside the 29 campaigns. Native owner gauges are candidate-only; original production default and owner parity remain open. |
| S05 follow-ups on the `a286832d` runtime | The [nine signed comparisons](../evidence/s05/signed-original-1618ca97/README.md) and original waiter lifecycle passed. The other 33 of 43 checks require new observations. | Review signature, lifetime and upstream DO differences separately from matching client replies. |

Run `python3 -B tools/reference/evidence_freshness.py --committed-only` to check a revision. The [replay instructions](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay) explain how to rerun affected campaigns. The [S05 verifier](../evidence/README.md#offline-verification) marks a mismatched runtime `STALE` and continues with archived controls. Only `PASS` counts for the candidate. `ARCHIVE PASS` leaves requalification open.

[Qualification history](../evidence/README.md#current-runtime-qualification) · [Adjudication queue](../evidence/s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness) · [Transport pair review](../evidence/s03/current-refresh-c1ee97d7/README.md) · [Policy and feed trials](../evidence/s04/policy-7212323b/README.md)

## Authority views

The optional `views` array gives each named view its own `zones` and optional `locally_served_zones` flag. One publication commits the default namespace and all views. In-flight queries retain their original generation.

| Selection step | Rule |
|---|---|
| Destination | Prefer the longest matching `destinations` prefix. An omitted list matches every listener. An unknown destination cannot match a scoped view. Wildcard UDP uses the packet destination and QUIC uses the local connection address when available. |
| Client | Break ties with the longest matching `clients` prefix. Treat IPv4-mapped addresses as IPv4. Declaration order has no effect. |
| No matching view | Use the default `zones`. |
| Matched view without the zone | Recursion may continue. The default authoritative namespace stays hidden. |

```json
{
  "generation": 1,
  "zones": [],
  "views": [
    {
      "name": "office",
      "clients": ["192.0.2.0/24", "2001:db8::/32"],
      "destinations": ["198.51.100.0/24"],
      "zones": [
        {
          "origin": "example.org.",
          "serial": 1,
          "primary": "ns.example.org.",
          "records": [
            {"name": "host.example.org.", "type": "A", "ttl": 60, "value": "192.0.2.8"}
          ]
        }
      ]
    }
  ]
}
```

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

[`ManagedFeed::reconfigure`](../crates/tdns-engine/src/feeds.rs#L128-L220) lets edits proceed during HTTP refresh. Publication rechecks the configuration generation under the writer lock, so even an A-to-B-to-A edit invalidates an old download. Disabling hides the rules but retains the cache. Re-enabling the same source restores them. A different source uses separate validators and cache files. S09 owns persistence of the configuration.

## Resource reports
The [native ownership extension](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md)
adds `native_socket_ownership version=1`: native non-pool UDP sockets,
established TCP streams and polled connection attempts. Managed reservations
remain separate. Monitors retain counters only; absent native mode is unavailable.
The current schema-4 Q046 pair at `9b8eed2e` passes source verification on reconciled tree `c2d4fbab`,
retains 13 original mappings, checks 42 native-owner checkpoints and rejects
43 candidate plus 14 original controls. Both captures measured one native UDP
socket while a flight was held, then zero after release and shutdown. Both
candidate iterative deadlines match the pinned original's 10,000 ms capture
schedule; the original process defaults and shared-work budget were not recorded.
The pinned original has no equivalent owner telemetry. Remaining owners, campaign
requalification, MC/DC and independent review stay open.

Enable `--resource-report` for Q046 (`S01-RESOURCE-001`). On Linux, [`SIGUSR1`](../crates/tdnsd/src/main.rs#L1017-L1028) adds a running report to standard error. At shutdown the daemon [waits up to 100 ms](../crates/tdnsd/src/main.rs#L1041-L1054) for monitored work to settle after services join. Both reports are opt-in.

| Record | What it measures | Limits |
|---|---|---|
| [`resource_budget version=3`](../crates/tdnsd/src/main.rs#L1071-L1109) | Phase, ingress and encrypted-client limits, request size and process RSS when available. | Per-listener ingress ownership is unavailable. RSS has no configured hard budget. |
| `client_admission` v1 | Client counts and limits. | A busy or poisoned registry reports `unavailable=true reason=busy_or_poisoned`. |
| [`native_resource_budget version=4`](../crates/tdns-resolver/src/pool.rs) | Workers, queue and flight limits, waiters, background permits, cache charges, expiry reclamations, FIFO evictions, plain retry misses and failure TTL. | Failure bytes have no configured limit. Optional validation reuse reports per-route entries and charges. Internal Hickory caches are unavailable. |
| [`forwarder_resource_budget version=3`](../crates/tdns-resolver/src/forwarder_resources.rs) | Active and queued work, waiters, flights, answer and failure cache charges, expiry records and omitted diagnostic counts. | Peers and views share capacity. Omitted text is discarded. |
| [`process_descriptors version=1`](../crates/tdnsd/src/main.rs#L1165-L1206) | Linux process-wide file and socket descriptor totals. `open_fds` includes the sampler’s `/proc/self/fd` handle. | No owner attribution. Failed or unsupported samples report both counts and `sampler_fd_included` as unavailable. These totals fall outside the paired comparison. |
| `resource_unmeasured version=2` | Names unconfigured RSS, socket-buffer and descriptor budgets. | Encrypted pool residency, Hickory validation cache use and non-QUIC retirement are unavailable. |

**Reading a sample.** Missing or busy monitors report unavailable values. Never count them as zero. Cache charges measure admission accounting. A quiescent resolver may still have cached entries. [Managed reservations](../crates/tdns-transport/src/connection_pool/resources.rs#L5-L43) can include callers waiting for capacity and draining QUIC connections. Aggregate and endpoint counts overlap. Do not add them. Independently sampled counters cannot establish a physical socket total.

For eligible DO=1 plain UDP retries, `cache_plain_signature_misses` counts fresh entries without signature capability. `cache_plain_ttl_misses` counts expired matches. Reclaimed entries contribute to neither counter.

**Paired evidence.** Two [pinned-original runs](../evidence/material-improvements/original-resource-reporting/README.md) observed one worker, a 50-task queue, and DoT reuse. Both iterative retries queued before release, correcting the [earlier observation](../evidence/material-improvements/original-resource-reporting/README.md#why-the-native-repeat-observation-changed) for `S01-RESOURCE-NATIVE-REPEAT`. The current [schema-4 comparison](../evidence/material-improvements/candidate-resource-comparison.json) at `9b8eed2e` covers configured UDP, DoT and deadline schedules, plus candidate iterative root-to-leaf rejoin, warm reuse and shutdown. Both candidate resolver and listener deadlines match the original capture's 10,000 ms iterative schedule; the terminal flight is held 3,200 ms before release. The original process defaults and shared-work budget were not captured, so default-value parity remains an evidence gap. The candidate's five minimized NS requests, six pre-release peer requests and warm read remain candidate-only. The [native socket comparator](../evidence/material-improvements/Q046-NATIVE-SOCKETS.md) rejected 43 candidate and 14 original controls. See [iterative qualification](../evidence/material-improvements/q046-ownership-follow-up.md#iterative-path-qualification-at-dc200fcf) for the historical schedule. The [VM108 mixed-TTL replay](../evidence/s15/vm108-cache-a7330b6f/README.md) measured a separate S15/Q042 cache-pressure workload, including higher candidate CPU and observed memory high-water values; it does not attribute Q046 ownership. Independent review, unmeasured upstream owners, decision coverage and S01 acceptance remain open.

## Verification and acceptance

Use the [implementation evidence](../evidence/material-improvements/README.md) and [earlier implementation checks](../evidence/PLAN-HISTORY.md#improvement-verification) for commands, failed probes and build-specific results. Only a reviewed [slice acceptance record](Technitium-Rust-Architecture.md#slice-acceptance-record) closes a gate.

## Implementation status of all recommendations

These labels describe the Rust implementation documented by the matrix. They
do not grant original-server parity, independent review, measured decision
coverage or slice acceptance; each row's remaining checks still apply.

| Status | Recommendations | Meaning |
|---|---|---|
| Implemented to the cited scope | MI-001–007, MI-009–027, MI-029–036, MI-038, MI-040, MI-042–049, MI-051–052, MI-056, MI-066–073 | The candidate has the described implementation or regression evidence. Comparison, review, broader workload and acceptance gaps remain per row. |
| Partial | MI-008, MI-028, MI-037, MI-039, MI-041, MI-050, MI-057–059, MI-061, MI-063 | A narrower implementation or development result exists; the remaining feature scope is listed in the matrix. |
| Planned | MI-053–055, MI-060, MI-062, MI-064–065 | The recommended capability is assigned to a later slice or remains unimplemented. |

The [registered replay](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay)
at `143fba4d` leaves 26 campaigns open. MI-067, MI-070 and MI-071 passed
their focused regressions on that Rust tree. Only MI-070 has a separate
registered campaign for those regressions.

## Exhaustive comparative-matrix recommendation ledger

Each task links to its evidence and detailed next check in the [comparative matrix](Technitium-Comparative-Matrix.md). The IDs refer to [behaviour questions](Technitium-Rust-Behaviour-Questions.tsv), test cases or [deviations](Technitium-Rust-Compatibility-Deviations.tsv). MI-073 links to the resource report above. All rows retain outstanding work.

### Routing and transport

| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |
| --- | --- | --- | --- |
| `MI-001` | [Authority views](Technitium-Comparative-Matrix.md#mi-001) | `Q048`<br>`S06-LOCAL-001`<br>`S06-LOCAL-002`<br>`S06-PUBLISH-001` | Compare recursive work and publication across destinations. |
| `MI-002` | [DoT pool lifetime](Technitium-Comparative-Matrix.md#mi-002) | `S03-POOL-LIFECYCLE-001`<br>`S05-DOT-REUSE` | Measure handshakes and tail latency across trust rotation. |
| `MI-003` | [DoH/2 reuse](Technitium-Comparative-Matrix.md#mi-003) | `S05-FORWARD-003` | [Pool and daemon schedules](../evidence/s05/DOH-CONNECTION-PROFILE.md) cover disconnect, idle close, held reload, queued recovery, received-POST/DATA resets and same-endpoint CA rotation. Compare immediate FIN, earlier request-write/reset boundaries, TLS resumption/native-route permutations and pinned-original counts; qualify matched load and independent review. |
| `MI-004` | [DoQ isolation](Technitium-Comparative-Matrix.md#mi-004) | `S05-FORWARD-005`<br>`S05-DOQ-SESSION-ISOLATION` | Rotate trust with one slot and rule out duplicate sends. |
| `MI-005` | [HTTP Age](Technitium-Comparative-Matrix.md#mi-005) | `S03-NATIVE-DOH-AGE`<br>`S05-FORWARD-002`<br>`S05-DOH-AGE` | Obtain matching native DoH observations and compare expiry. |
| `MI-006` | [UDP encoding](Technitium-Comparative-Matrix.md#mi-006) | `S03-UDP-002`<br>`Q021`<br>`S03-UDP-001` | Review 27 EDE and two glue differences. Extend to S07 transfers. |
| `MI-007` | [Forwarder recovery](Technitium-Comparative-Matrix.md#mi-007) | `S05-FAILURE-001`<br>`S05-FORWARD-002` | Match load and measure sends, recovery time and p99. |
| `MI-008` | [Client fairness](Technitium-Comparative-Matrix.md#mi-008) | `S03-CLIENT-FAIRNESS-001`<br>`S05-ADMISSION-001`<br>`S05-ADMISSION-002` | Candidate shared-NAT saturation and capacity recovery now pass in default and DNSCrypt daemon runs. Resolve the matched-original evidence gap, measure changed admission/cancellation pairs, and complete independent review. |
| `MI-009` | [Waiter cancellation](Technitium-Comparative-Matrix.md#mi-009) | `S05-WAITER-CAP`<br>`S05-ADMISSION-002`<br>`S05-SHARING-002` | Distinguish immediate TCP FIN from deadline expiry. |

### ECS and validation work

| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |
| --- | --- | --- | --- |
| `MI-010` | [Overlapping ECS scopes](Technitium-Comparative-Matrix.md#mi-010) | `S05-ECS-001`<br>`S05-ECS-LONGEST` | Repeat broad-first publication across views during refresh. |
| `MI-011` | [Exact ECS sources](Technitium-Comparative-Matrix.md#mi-011) | `S05-ECS-EXACT` | Review the extra fetch and selected scope through expiry. |
| `MI-012` | [AD without DO](Technitium-Comparative-Matrix.md#mi-012) | `S05-ECS-AD-REQUEST` | Test cold requests, checking-disabled reads and invalid proofs. |
| `MI-013` | [Broad scope expiry](Technitium-Comparative-Matrix.md#mi-013) | `S05-ECS-001`<br>`S05-ECS-EXPIRED` | Enable stale serving and change views during refresh. |
| `MI-014` | [Explicit source zero](Technitium-Comparative-Matrix.md#mi-014) | `S05-ECS-ZERO-COLLISION` | Vary priming order and expiry independently per view. |
| `MI-015` | [Signed zero cap](Technitium-Comparative-Matrix.md#mi-015) | `S05-NATIVE-ECS-CAP0` | Expire scoped and unscoped entries during reload. |
| `MI-016` | [Private client identity](Technitium-Comparative-Matrix.md#mi-016) | `S05-ECS-001` | Check disclosure and reuse after configuration changes. |
| `MI-017` | [Public ECS cost](Technitium-Comparative-Matrix.md#mi-017) | `S05-ECS-VALIDATION-WORK` | Hold partitioning fixed and count leaf, DS and DNSKEY work. |
| `MI-018` | [ECS inference and caps](Technitium-Comparative-Matrix.md#mi-018) | `S05-NATIVE-ECS-INFER-SPECIAL`<br>`S05-ECS-CAP-REPLY`<br>`S05-ECS-V6-CAP-REPLY` | Vary proxy identity and the supplied public subnet. |
| `MI-019` | [Validation reuse](Technitium-Comparative-Matrix.md#mi-019) | `S05-ECS-VALIDATION-WORK` | Repeat overlap trials with reuse enabled and disabled. |
| `MI-020` | [Native zero cap](Technitium-Comparative-Matrix.md#mi-020) | `S05-ECS-001`<br>`S05-NATIVE-ECS-CAP0` | Observe unsigned cache entries through route reload. |

### Resolution and cache

| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |
| --- | --- | --- | --- |
| `MI-021` | [Unsolicited ECS](Technitium-Comparative-Matrix.md#mi-021) | `S05-ECS-001`<br>`S05-ECS-UNSOLICITED` | Review rejection, failure caching and recovery across clients. |
| `MI-022` | [Minimised NXDOMAIN](Technitium-Comparative-Matrix.md#mi-022) | `S05-NEG-MINIMIZED-001` | Compare adjacent reads and duplicate cold NS work. |
| `MI-023` | [Plain retry](Technitium-Comparative-Matrix.md#mi-023) | `S05-FAILURE-001` | Review capability and expiry misses under cache pressure. |
| `MI-024` | [Malformed EDE](Technitium-Comparative-Matrix.md#mi-024) | `S05-POS-EDE-ADMISSION` | Check BlockedCache differences and stale refresh. |
| `MI-025` | [Ordered EDE options](Technitium-Comparative-Matrix.md#mi-025) | [`S03-EDE-OPTIONS-COMPACT-VALID`](../evidence/s03/current/EDE-OPTIONS.md) | Refresh the compiled decision mapping for both option orders. |
| `MI-026` | [Oversized diagnostics](Technitium-Comparative-Matrix.md#mi-026) | `S05-FORWARD-002`<br>`S05-MULTI-EDE-BOUND` | Reverse peer order at and around the message limit. |
| `MI-027` | [SOA ownership](Technitium-Comparative-Matrix.md#mi-027) | `S05-STALE-001`<br>`S05-NEG-ADMISSION` | Repeat competing negative publications on other routes. |
| `MI-028` | [ECS lookup cost](Technitium-Comparative-Matrix.md#mi-028) | `S05-ECS-001` | Profile multi-view workloads before adopting a prefix index. |
| `MI-029` | [Expired entry reclamation](Technitium-Comparative-Matrix.md#mi-029) | `S05-CACHE-MAINTENANCE-001`<br>`S05-NATIVE-EXPIRED-EVICTION` | [Candidate byte-pressure sweep](../evidence/s05/cache-maintenance-boundary-5ca9deca.md) covers every expired position 0–16 and validates exact expiry/FIFO counters, ordering and charge accounting. Production pressure, longer soak, cost/memory measurements, MC/DC and independent review remain open; no campaign baseline advanced. |
| `MI-030` | [Hot answers](Technitium-Comparative-Matrix.md#mi-030) | `S05-CACHE-ADMISSION-001` | Measure churn and contention before changing FIFO. |
| `MI-031` | [Stale TTL](Technitium-Comparative-Matrix.md#mi-031) | `S05-STALE-REPLY-TTL`<br>`Q027` | Review the default, upper bound and downstream recovery. |
| `MI-032` | [Signature expiry](Technitium-Comparative-Matrix.md#mi-032) | `S05-STALE-001`<br>`S05-STALE-002` | Repeat outage and reconfiguration with a downstream cache. |
| `MI-033` | [Incomplete refresh](Technitium-Comparative-Matrix.md#mi-033) | `S05-STALE-002` | Vary ECS scopes and review empty NOERROR replacement. |
| `MI-034` | [Signed zero TTL](Technitium-Comparative-Matrix.md#mi-034) | `S05-STALE-002`<br>`S05-ECS-001`<br>`S05-STALE-ZERO-DENIAL` | Check two views and downstream retries. |
| `MI-035` | [Contradictory denial](Technitium-Comparative-Matrix.md#mi-035) | `S05-NEGATIVE-SEMANTIC`<br>`S05-VALIDATION-002` | Review checked, checking-disabled and repeated checked reads. |
| `MI-036` | [Exact expiration](Technitium-Comparative-Matrix.md#mi-036) | `Q040`<br>`S05-VALIDATION-002` | Separate fresh equality from cached and stale expiry. |
| `MI-037` | [Denial synthesis](Technitium-Comparative-Matrix.md#mi-037) | `Q040`<br>`S05-VALIDATION-002` | Resolve Q040 gaps before testing bounded RFC 8198 reuse. |
| `MI-038` | [Validation lifetime](Technitium-Comparative-Matrix.md#mi-038) | `S05-VALIDATION-TTL-CAP`<br>`Q040` | Match eviction and byte budgets on both resolvers. |
| `MI-039` | [Persistent cache](Technitium-Comparative-Matrix.md#mi-039) | `S05-CACHE-ADMISSION-001` | Test opt-in restore with changed policy and expired entries. |

### DNSSEC and encrypted transport

| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |
| --- | --- | --- | --- |
| `MI-040` | [Algorithms 18 and 19](Technitium-Comparative-Matrix.md#mi-040) | `S05-PQ-DNSSEC-001`<br>`S05-PQ-DNSSEC-002` | Repeat original comparisons with invalid proofs and named anchors. |
| `MI-041` | [Algorithm 18 signing](Technitium-Comparative-Matrix.md#mi-041) | `S05-PQ-DNSSEC-001`<br>`S10-RECOVERY-001` | S10 must test online signing and presigned import. |
| `MI-042` | [Independent validators](Technitium-Comparative-Matrix.md#mi-042) | `S05-PQ-DNSSEC-001`<br>`S05-PQ-DNSSEC-002` | Match BIND resolution paths and cross-zone transitions. |
| `MI-043` | [Advertised PQ policy](Technitium-Comparative-Matrix.md#mi-043) | `S05-PQ-DNSSEC-002` | Compare strict and ordinary views through DS changes. |
| `MI-044` | [DNSKEY reuse](Technitium-Comparative-Matrix.md#mi-044) | `S05-PQ-DNSSEC-001`<br>`S05-DNSKEY-REUSE` | Count original key requests on the BIND rollover schedule. |
| `MI-045` | [Parent DS changes](Technitium-Comparative-Matrix.md#mi-045) | `S05-PQ-DNSSEC-002` | Distinguish cached answers from cached failures in diagnostics. |
| `MI-046` | [Compact MTL proofs](Technitium-Comparative-Matrix.md#mi-046) | `S05-PQ-DNSSEC-002` | Validate downstream over native DoH through key changes. |
| `MI-047` | [MTL rollover](Technitium-Comparative-Matrix.md#mi-047) | `S05-PQ-DNSSEC-002` | Repeat six publications with a downstream validator. |
| `MI-048` | [Hybrid TLS](Technitium-Comparative-Matrix.md#mi-048) | `S03-PQ-TLS-005` | Verify group reporting, refusals and certificate rotation. |
| `MI-049` | [Encrypted padding](Technitium-Comparative-Matrix.md#mi-049) | `S05-FORWARD-004` | Map the independent query and reply conditions. |
| `MI-050` | [TLS first flight](Technitium-Comparative-Matrix.md#mi-050) | [`S03-PQ-TLS-006`](../evidence/s03/TLS-FIRST-FLIGHT.md) | Repeat mixed-share trials when rustls exposes server selection. |

### Authority, filtering and operations

| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |
| --- | --- | --- | --- |
| `MI-051` | [Private record types](Technitium-Comparative-Matrix.md#mi-051) | `S07-XFR-001`<br>[`S02-RR-ANAME-001`](../evidence/s02/private-records/records.tsv) | Extend S02 codec checks to S07 transfer round trips. |
| `MI-052` | [Online zone approval](Technitium-Comparative-Matrix.md#mi-052) | `Q049`<br>`S06-PUBLISH-001`<br>`S06-PUBLISH-002` | Compare abandoned previews, stale approvals and disconnects. |
| `MI-053` | [Secondary expiry](Technitium-Comparative-Matrix.md#mi-053) | `S07-REFRESH-002` | S07 must test retry floors beyond the expiry deadline. |
| `MI-054` | [RRset API](Technitium-Comparative-Matrix.md#mi-054) | `S09-API-005` | S09 must distinguish an omitted TTL from zero. |
| `MI-055` | [Key retirement](Technitium-Comparative-Matrix.md#mi-055) | `S10-RECOVERY-001` | S10 must check delayed parent updates and restart. |
| `MI-056` | [Empty feed downloads](Technitium-Comparative-Matrix.md#mi-056) | `S04-LISTS-001`<br>`Q022` | Check per-feed timestamps, concurrent edits and restart in S09. |
| `MI-057` | [Rule explanation](Technitium-Comparative-Matrix.md#mi-057) | `S04-EXPLAIN-001`<br>`S04-EXPLAIN-002`<br>`Q023` | Review redaction and attribution before live integration. |
| `MI-058` | [Dispatch explanation](Technitium-Comparative-Matrix.md#mi-058) | `S04-IMPACT-002`<br>`S08-ORIGIN-001`<br>`Q024` | Change the CNAME target policy on cold and warm reads. |
| `MI-059` | [Installed service](Technitium-Comparative-Matrix.md#mi-059) | [`S14-PACKAGE-001`](../packaging/linux/README.md) | Repeat on booted x86-64 and ARM64 hosts in S14. |
| `MI-060` | [Block attribution](Technitium-Comparative-Matrix.md#mi-060) | `S08-ORIGIN-001`<br>`S08-ORIGIN-002`<br>`Q028` | S08 must separate local blocks from identical peer answers. |
| `MI-061` | [Partial edits](Technitium-Comparative-Matrix.md#mi-061) | `S09-REVERT-002` | S09 must roll back a listener change when the port is occupied. |
| `MI-062` | [Lease-owned DNS](Technitium-Comparative-Matrix.md#mi-062) | `S11-RESERVATION-002`<br>`Q032` | S11 must preserve static owners through lease expiry. |
| `MI-063` | [Concurrent feed edits](Technitium-Comparative-Matrix.md#mi-063) | `Q047`<br>`S04-LISTS-001` | Review Q047 and reconcile group edits in the S09 transaction. |
| `MI-064` | [Private query history](Technitium-Comparative-Matrix.md#mi-064) | `S08-ORIGIN-001`<br>`S08-ORIGIN-002` | S08 must check retention, paging and exhausted budgets. |
| `MI-065` | [Setting provenance](Technitium-Comparative-Matrix.md#mi-065) | `S09-REVERT-001`<br>`S09-REVERT-002` | S09 must explain read-only settings and activation requirements. |

### Transport, forwarding and resource follow-up

| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |
| --- | --- | --- | --- |
| `MI-066` | [Scoped UDP replies](Technitium-Comparative-Matrix.md#mi-066) | `Q045`<br>`S03-UDP-LINK-LOCAL`<br>`S03-UDP-DEST-001`<br>`S03-UDP-DEST-002` | The endpoint deviation is approved. Measure coverage for S03. |
| `MI-067` | [Forwarding index](Technitium-Comparative-Matrix.md#mi-067) | `S05-MULTI-CAP` | The 64-target route cap now shares its source with the resolver mask width and rejects unrepresentable target bits. Requalify 63/64/65 boundaries, competing-client fairness and recovery, then decide the long-term ceiling with dedicated-host evidence; do not raise only the route cap because active-work concurrency remains limited separately. |
| `MI-068` | [Warm-cache reads](Technitium-Comparative-Matrix.md#mi-068) | `S15-IO-001`<br>`Q042` | Qualify Q042 target loads independently of loopback cache hits. |
| `MI-069` | [Bounded SIEVE](Technitium-Comparative-Matrix.md#mi-069) | `S05-CACHE-ADMISSION-001` | Measure queued callers and review victim order under pressure. |
| `MI-070` | [Question backoff](Technitium-Comparative-Matrix.md#mi-070) | `S05-FAILURE-001`<br>`S05-FORWARD-002` | Match post-send timeouts, cancellation and recovery. |
| `MI-071` | [Shared lookups](Technitium-Comparative-Matrix.md#mi-071) | `S05-SHARING-001`<br>`S05-MULTI-SHARE-STRICT`<br>`S05-FORWARD-002` | Review opaque EDNS separation, compare signed requests, and qualify the shared-waiter response margin against original EDE timing. |
| `MI-072` | [DoH response caching](Technitium-Comparative-Matrix.md#mi-072) | `S03-DOH-001`<br>`S03-DOH-NO-STORE`<br>`S03-DOH-002` | Test success and refusal through a shared cache across views. |
| `MI-073` | [Resource ownership](Technitium-Comparative-Matrix.md#mi-073) | `Q046`<br>`S01-RESOURCE-001` | Keep native UDP/TCP owner gauges separate from managed reservations, preserve explicit unavailable states for unmeasured transports, and complete owner-lifecycle, MC/DC and independent review. |
