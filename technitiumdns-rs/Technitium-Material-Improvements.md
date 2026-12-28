# Material improvements and implementation follow-through

These sixteen recommendations began at `9a58c9bb`. The [architecture](Technitium-Rust-Architecture.md#5-implementation-slices-and-release-gates) keeps S01 and S03–S06 open. Q046–Q049 cover resource reporting, feed edits, authority views and live approval. Earlier reviews apply to the builds they assessed.

Complete the S05/S06 integrated review before advancing to S07. Candidate regressions, original-server comparisons and independent acceptance are separate checks.

| Slice | Recommendation | Implementation in this increment | Remaining work |
|---|---|---|---|
| S00 | Identify campaigns affected by input changes | The [freshness registry](../evidence/campaign-inputs.json) covers 28 campaigns, with separate MI-006 UDP, historical shared-host and target-host Q042 entries. The performance workflow records source, toolchain, lockfile, executable and privacy-filtered host identities for each new diagnostic build. | Requalify changed captures. Historical records with missing host identities remain explicit gaps and are not reconstructed. The [Q042 target-host plan](../evidence/performance/q042-qualification-plan.json) remains unqualified until its declared hardware, service limits, paired runs, independent traffic accounting and review are supplied. |
| S01 | Consolidate resource budgets and shutdown reconciliation | [Native v4 and explicit-forwarder v3 reports](#resource-reports) sample native and explicit-peer work, cache charges, client admission, managed upstream ownership, native cache expiry reclamations and FIFO evictions, and omitted response diagnostics. | [Q046](../evidence/material-improvements/q046-ownership-follow-up.md) pairs 13 fields and both configured transports. Independent review and S01 acceptance remain open. Default Hickory pooling, unbudgeted sockets and future application tasks remain unmeasured. |
| S02 | Expand codec property testing and fuzzing | A deterministic 10,000-example test checks ANAME, FWD and APP fields and opaque extensions through decode and re-encode | Independent signed-message and transfer-boundary extensions belong to S07. Existing bounded fuzz targets remain available. |
| S03 | Map the DoT handshake replay to source | The [listener TLS campaign](../evidence/s03/LISTENER-TLS-PAIR-REVIEW.md#current-source-handshake-qualification) isolates deadline expiry and handshake success as separate source conditions across five cases, two builds and twenty replayed profiles. | All four candidate pairs remain pending independent review; this harness carries no daemon release credit and does not close Q037 or the S03 denominator. |
| S04 | Preserve edits during refresh | [Feed generations](#feed-configuration-and-resource-diagnostics) reject obsolete downloads after URL, parser or enabled-state changes, including A-to-B-to-A edits. | Review Q047. S09 must still publish group assignments and durable configuration atomically. |
| S04 | Read-only policy simulation | [Saved policy checks](../evidence/s04/policy-ef475e9c/README.md) evaluate client, listener, type, group, winning sources and supplied CNAME targets in the dispatcher. | Live answer provenance and the operator interface remain open for S08/S09 integration. |
| S06 | Client-specific authoritative views | Immutable per-view zones, longest-prefix selection, IPv4/IPv6 clients, atomic persistence and per-view diff/removal review | Listener/key selection, current integrated compatibility comparison and independent review remain open. |
| S06 | Online zone review and publication | Opt-in private Unix control socket serves preview and digest/base-generation approval through the existing durable writer | Operator identity and RBAC integration belong to S09. Rejected reviews leave active data intact. |
| S07 | Transactional transfers and deadline-aware refresh | Original transfer and UPDATE evidence retained | Implement after S05/S06 integrated review. Include serial arithmetic, TSIG, interrupted transfers, expiry and restart. |
| S08 | Bounded query provenance and history | Transport and resolver diagnostics remain available | Record real decision attribution, redact before persistence, and verify retention, cardinality, pagination and drop counts. |
| S09 | Transactional configuration | Existing authority transactions and new local online controls form an input | Complete v15 API contracts, permissions, activation, listener rollback, import and cold-restart recovery. |
| S10 | Durable signing-key lifecycle | Resolver validation evidence retained | Implement authoritative signing, parent-DS confirmation, rollover, retirement and controlled recovery after prerequisites. |
| S11 | Lease-owned DNS reconciliation | Ownership scenarios retained in Q032 | Implement isolated DHCPv4 leases and A/PTR ownership reconciliation after prerequisites. |
| S12 | Versioned app contracts and isolation | Native hook ordering retained | Complete first-party contracts, quotas, cancellation and extension failure handling after prerequisites. |
| S13 | Generation-based replication and recovery | Q030 scenarios retained | Implement shared/local field ownership, atomic checkpoints, idempotent retry, promotion and mixed-version trials. |
| S14 | Installed-service recovery on both architectures | Existing disposable install-root tests retained | Verify booted x86-64/ARM64 systemd hosts, interrupted migration, resolver state, upgrade and rollback. |
| S15 | Automated release qualification | CI emits campaign freshness reports, runs their mutation tests and records shared-host performance build environments. | Recheck affected campaigns when inputs change. Complete independent deviation decisions, measured condition coverage and target-host performance budgets. |

## Campaign freshness

The [positive DNAME correction](../evidence/s05/dname-resolution/README.md) at `6f3bb89a` passes its before/after regression. The [denial handoff](../evidence/s05/denial-handoff/README.md) was repeated at `a0ed595b` after the TTL, SIEVE and filtering changes, alongside a new [independent insecure-child completion control](../evidence/s05/insecure-child-control/README.md). Eight child-control daemons verify 40 resolver replies, 40 authority controls and 104 physical exchanges, including checked/CD isolation and three invalid-proof controls. That build has 1,149 passing tests and 16 explicit ignores; 80 focused evidence and observer tests pass. Further DNAME variants, bare-referral disposition, original comparisons, independent review and acceptance remain open.

At `5e35e376` the [Q046 replay](../evidence/material-improvements/q046-ownership-follow-up.md#current-candidate-replay-at-5e35e376) matched all 13 mapped fields against the retained original observations for configured UDP, DoT and deadline rejoin. The comparator rejected 25 candidate and 14 original controls. This separate comparison leaves iterative parity, performance, unmeasured upstream owners and S01 acceptance open.

The [committed-input report](../evidence/material-improvements/campaign-freshness-5e35e376.json) flags all 28 registered campaigns for requalification at `5e35e376`. Run `python3 -B tools/reference/evidence_freshness.py --require-unchanged` to check the selected checkout. Changed inputs invalidate the earlier source bindings. The [checkpoint](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md) records the integrated verifier stopping at the earlier forwarder capture. The separate [Q046 verifier](../tools/reference/verify_q046_current.py) rebuilds the comparison from both captures and checks their source inputs.

Use the [qualification history](../evidence/README.md#current-runtime-qualification) for the builds that passed and the [adjudication queue](../evidence/s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness) for outstanding comparisons and independent decisions.

| Campaigns | Recorded evidence | Required follow-up |
|---|---|---|
| Integrated forwarding and nine companion campaigns | [61 release tests at `68857437`](../evidence/s05/integrated-forwarder-68857437/README.md) and [earlier companion replays](../evidence/s05/RESOLVER-REPLAY-1024c3eb.md) | Rebuild the forwarder evidence first. Check signature differences and upstream DO separately from client replies. |
| S03 transport and listener checks | [Inventory and replay at `26504c2d`](../evidence/s03/current-refresh-26504c2d/README.md) | Reconcile the new binary with the source inventory. Review eleven proposed pairs, duplicate physical blocks, skipped evaluations and counterless functions. |
| Three transport harnesses | [40 profiles at `a7330b6f`](../evidence/s03/receive-harness-a7330b6f/README.md) | Independently review all ten candidate pairs. |
| S04 policy and feed observations | [Policy refresh](../evidence/s04/policy-ef475e9c/README.md) and [previous feed observations](../evidence/s04/policy-68dc24e0/README.md) | Requalify the optimized daemon feed check with the S03 inventory and review the proposed pairs. |

The [DNSCrypt profile check](Technitium-Rust-DNSCrypt.md#local-branch-integration) independently rejected both input digests at `5e35e376`. The [denial corpus](../evidence/s05/COMPATIBILITY-ADJUDICATION.md#ordinary-dnssec-denial-validation), ECS schedules and [VM108 pressure trial](Technitium-Rust-Authority-Checks.md#q042-socket-performance-and-optional-acceleration) also have individual source checks. Keep the [earlier campaign audit](../evidence/material-improvements/campaign-verification-insecure-child-a0ed595b.json) and [retry and SOA results](../evidence/s05/retry-and-soa/README.md) scoped to their recorded builds.

## Authority views

An optional `views` array extends the existing authority manifest. A view has a unique name, canonical client prefixes, optional canonical destination prefixes, its own `zones` and an optional `locally_served_zones` flag. Omitting `destinations` makes the view eligible on every local address. Ingress-aware selection chooses the longest matching destination prefix first and the longest matching client prefix second; equal selectors are rejected before publication. The default `zones` apply when no view matches. A matched view supplies the whole authoritative namespace for that ingress. An absent zone in that view can continue through the existing recursive path. It cannot expose a default authoritative zone. Wildcard UDP preserves each packet's destination, and wildcard QUIC uses the per-connection local IP when the platform exposes it. An unspecified ingress destination cannot match a destination-scoped view.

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

Prefix precedence is independent of declaration order. IPv4-mapped addresses use IPv4 identity. Duplicate or ambiguous selectors, IPv4-mapped prefix aliases, prefixes with host bits, empty client sets and invalid identifiers are rejected. The complete manifest is limited to 8 MiB, 128 views, 1,024 client prefixes, 1,024 destination prefixes, 65,536 selector pairs, 4,096 zones and the existing shared name budget. No TSIG-based view selection is claimed. The daemon-level wildcard UDP regression verifies that requests to two local addresses select their separate namespaces and replies retain the requested destination; IPv6 destination selection has a library regression. These candidate-only checks do not establish original-server parity or S06 acceptance.

One publication commits the default namespace and all views. Existing serial and ownership checks apply within each retained view. Queries that pin an older snapshot retain that complete generation. Preview identifies view assignment and local-zone changes, plus per-view RRset changes. Removing a scoped zone requires `--confirm-remove-view VIEW ZONE` during approval.

## Online authority review

Add `--authority-state STATE_DIR --authority-control` to the [daemon configuration](../crates/tdnsd/src/main.rs). Use a private directory with mode 0700. The local [Unix socket](../crates/tdnsd/src/authority_control.rs) is `STATE_DIR/authority-control.sock` with mode 0600. Online commands use the running resolver configuration and reject a separate `--resolver-config`.

```sh
tdnsd authority preview --online --state STATE_DIR --manifest CANDIDATE_JSON
tdnsd authority approve --online --state STATE_DIR --manifest CANDIDATE_JSON --sha256 REVIEWED_DIGEST --base-generation REVIEWED_GENERATION
```

Use the digest and base printed by preview. Include every requested removal confirmation. Preview stages no durable data, so abandoning it leaves the active generation intact. A changed candidate, stale base or missing confirmation fails approval. The existing publication writer rechecks snapshot identity under its lock, admits the rename only after validation and finishes durability after admission. DNS readers continue on immutable snapshots during the operation.

Control input and output are bounded and use read/write deadlines. The daemon joins the publication writer even when the operator disconnects. If a complete approval loses its reply, inspect the active generation before retrying. Regular files and symlinks at the socket path are preserved and cause startup rejection. Clean shutdown removes only the socket inode owned by this service. A stale socket can be recovered after the exclusive store lock has been acquired.

## Feed configuration and resource diagnostics

[`ManagedFeed::reconfigure`](../crates/tdns-engine/src/feeds.rs#L128-L220) implements the library part of [Q047](Technitium-Rust-DNS-Checks.md#q047--feed-edits-during-refresh). It uses the same source/parser-specific cache files as ordinary refresh. Editing the configuration does not wait for HTTP. A download records its configuration generation and checks it again under the writer lock before publication. Disabling a feed removes it from readers while retaining its last usable cache. Re-enabling the same source restores those rules. Replacing the source selects its separate validator and cache. Persistence of the configuration itself belongs to the future management transaction.

## Resource reports

Enable `--resource-report` for Q046 and `S01-RESOURCE-001`. The [version 2 checks](../evidence/material-improvements/README.md#consolidated-resource-reporting-at-909a835d) and [version 3 signed lifetime replay](../evidence/s05/denial-corpus-647fc959/README.md#paired-observations) describe earlier builds. The current native version 4 and explicit-forwarder version 3 reports add cache expiry reclamations, FIFO evictions, plain retry miss reasons and omitted diagnostic counts. On Linux, [`SIGUSR1`](../crates/tdnsd/src/main.rs#L1017-L1028) appends a running report to the usual counters on standard error. After joining services the daemon [waits up to 100 ms](../crates/tdnsd/src/main.rs#L1041-L1054) for monitored resolver work to settle, then reports shutdown state. Without this option neither report is emitted.

Two [pinned-original runs](../evidence/material-improvements/original-resource-reporting/README.md) measured one worker, a 50-task queue, held flights and DoT reuse in separate network namespaces. Both original iterative retries were queued before release. This corrects the observation behind `S01-RESOURCE-NATIVE-REPEAT`. The [paired comparison](../evidence/material-improvements/candidate-resource-comparison.json) now binds two Rust captures to `5e35e376`; it maps 13 fields and compares the same configured UDP and DoT schedules against both Rust resolver paths. Rejoin, warm and second unique DoT replies matched. The [ownership follow-up](../evidence/material-improvements/q046-ownership-follow-up.md) separates TCP closure, waiter expiry, flight retention, idle TLS ownership and shutdown. Retirement timers and process socket totals remain outside the match. Independent review and S01 acceptance remain open.

| Record | What the sample establishes |
|---|---|
| [`resource_budget version=3`](../crates/tdnsd/src/main.rs#L1071-L1109) | Phase, ingress limits, request size, encrypted-client limits and process RSS in bytes where available. Listener-specific ingress ownership is unavailable. Linux reads `/proc/self/status`. RSS has no configured hard budget. |
| `client_admission` | Successful samples use the existing version 1 counters. Busy or poisoned registries emit `unavailable=true reason=busy_or_poisoned`. |
| [`native_resource_budget version=4`](../crates/tdns-resolver/src/pool.rs) | Workers, configured foreground queue allowance, foreground flight ceiling and sampled acquisition waiters, flights, background, prefetch and refresh permits, cache charges, expiry reclamations, FIFO evictions, plain retry signature and TTL misses, failure entries, expiry records and failure TTL. The native failure byte limit is unconfigured. Opt-in authenticated validation reuse reports configured per-route limits and sampled entries/charges. Hickory's internal resolver caches remain unavailable. |
| [`forwarder_resource_budget version=3`](../crates/tdns-resolver/src/forwarder_resources.rs) | Active and queued work, waiters, single- and multi-target flights, answer and failure cache charges and expiry records, plus a bounded count of omitted response diagnostics. Clones across peers and views share one capacity domain. No omitted diagnostic text is retained. |
| `resource_unmeasured version=2` | Process RSS, socket-buffer and file-descriptor budgets are unconfigured. Encrypted pool residency, Hickory internal validation cache use and non-QUIC retirement are unavailable. |

Native version 4 adds [two per-caller fields](../evidence/s05/retry-and-soa/README.md#plain-retry-misses) for DO=1 lookups on routes that support plain UDP retry. `cache_plain_signature_misses` counts fresh plain entries that lack signature capability. `cache_plain_ttl_misses` counts matching entries already past their TTL. Reclaimed entries leave no evidence for either count. The existing 16 resolver events and the meanings of earlier report fields are unchanged.

Both resolver records use `sampling=best_effort`. A missing mode emits `unavailable=true`. Busy or poisoned collections report unavailable values. Cache byte charges measure admission accounting. A sampled cache may contain entries while the resolver is quiescent.

[Managed upstream counters](../crates/tdns-transport/src/connection_pool/resources.rs) report aggregate and endpoint reservations, claims and waiters, plus specifically identified QUIC draining reservations. Other protocol retirement is unavailable; DoH driver teardown remains represented by its outstanding reservation and claim. A reservation can belong to a caller waiting for aggregate capacity. These independently sampled counters cannot establish a physical socket total. Monitors retain accounting state without retaining pools or changing reuse. Check for idle or draining connections, outstanding work and missing required samples when `quiescent=false`. A true value applies only to that resolver and its managed connections. Other upstream owners remain unavailable.

## Verification and acceptance

The [implementation evidence](../evidence/material-improvements/README.md) records commands, results and failed probes. Independent review, condition-level measurements, unmeasured owners and S01 acceptance remain open. S07 follows the required S05/S06 integrated review.

The [resolver crate verification](../evidence/s05/resolver-crate-7a0ed8c8.md) passed 259 tests with one ignored at `7a0ed8c8` under Rust 1.99.1. Original-runtime comparisons and integrated S05/S06 acceptance remain open.

On the earlier candidate, the locked Rust 1.99.1 workspace build and default workspace test suite passed. Workspace all-target Clippy passed with `-D warnings`; optional DNSCrypt Clippy, workspace DNSCrypt-filtered tests, `tdns-dnscrypt` tests (11 passed), feature build, daemon admin check and Node admin tests passed. Clippy and DNSCrypt runs used debug symbols and incremental compilation disabled to fit available build filesystems. Q046 counter integration and EDE order/boundary regressions passed. The [current Q046 replay](../evidence/material-improvements/q046-ownership-follow-up.md#reproduction) rejected 14 original and 25 candidate controls.

At `68857437`, [integrated forwarding](../evidence/s05/integrated-forwarder-68857437/README.md) passed 61 release tests. The [default cache and UDP checks](../evidence/s05/cache-default-68857437/README.md) and [plain retry replay](../evidence/s05/plain-retry-cache/README.md) passed on the same release executable. At that revision verification next stopped at the S03 source inventory. The Q046 pair has its own source-bound evidence. Exact pinned-server EDE boundary and completion-order cases remain unrun. The older record covers only large-diagnostic overflow.

## Exhaustive comparative-matrix recommendation ledger

The task rows in the [comparative matrix](Technitium-Comparative-Matrix.md) carry stable `MI-001` through `MI-072` identifiers. The ledger also tracks Q046 under `MI-073`. The matrix remains the source for each existing implementation, comparison evidence and exact next check; this ledger records owning cases and disposition so an implemented observation is not mistaken for completed acceptance.

| ID | Owning case IDs | Matrix task | Disposition |
|---|---|---|---|
| `MI-001` | `Q048`, `S06-LOCAL-001`, `S06-LOCAL-002` | Serve different zones to different clients | The [destination-view regression](../evidence/s06/destination-views-candidate-only.md) covers wildcard UDP and QUIC ingress. Compare destination and client precedence with pinned Technitium through publication and restart. |
| `MI-002` | `S03-POOL-LIFECYCLE-001`, `S05-DOT-REUSE` | Tune idle DoT connection reuse | Open: S03 and S05 comparisons or independent review remain; use the specific replay and checks in this matrix row. |
| `MI-003` | `S05-FORWARD-003` | Reuse explicit-peer DoH/2 connections | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-004` | `S05-FORWARD-005`, `S05-DOQ-SESSION-ISOLATION` | Reuse DoQ sessions across cold misses | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-005` | `S03-NATIVE-DOH-AGE`, `S05-FORWARD-002`, `S05-DOH-AGE` | Account for HTTP cache age in an explicit DoH answer | Open: S03 and S05 comparisons or independent review remain; use the specific replay and checks in this matrix row. |
| `MI-006` | `S03-UDP-002` | Exercise UDP wire limits through the public encoder | Implemented with recorded paired unsigned and signed qualification: the [source-bound `d023ef45` record](../evidence/s03/udp-boundaries/requalification-d023ef45/README.md) binds 109 unsigned boundary seeds and six signed DNSSEC budgets to two pinned-original and one Rust UDP/TCP run. The [candidate signed-encoder record](../evidence/s03/udp-boundaries/DNSSEC-REGRESSIONS.md) checks complete and oversized DNSKEY/A RRSIG replies and transaction-signature rejection; the focused TSIG preservation regression passed at `14b1cc7a`, while the full paired corpus remains bound to `d023ef45`; the [source-bound MSRV and AddressSanitizer record](../evidence/s03/udp-boundaries/requalification-d023ef45/fuzz-runs.json) verifies all 114 generated seeds at `d023ef45`. All 109 unsigned TCP wires and all six signed UDP/TCP results matched; 80 unsigned UDP responses matched and Rust stayed within every negotiated budget. The 27 EDE-priority and two no-EDNS glue decisions await independent review. S07 transfer Q021, S03 acceptance and independent compatibility review remain open. |
| `MI-007` | `S05-FAILURE-001`, `S05-FORWARD-002` | Confirm a failing forwarder is ready to receive traffic again | Partial: the [source-bound `46a36532` record](../evidence/s05/adaptive-health-regressions-46a36532.json) verifies six controlled-peer cases and eight resolver health cases. It includes a regression for expired endpoint history whose longer retry backoff previously rejected the first request after the route stopped being marked impaired. The cancellation control uses AAAA so it does not claim that a shared unsigned-A worker stops when its caller leaves. Pinned-original comparison, matched-load send/recovery/tail measurements and independent review remain open. |
| `MI-008` | `S03-CLIENT-FAIRNESS-001`, `S05-ADMISSION-001`, `S05-ADMISSION-002` | Keep one client from occupying waiting slots | Open: S03 and S05 comparisons or independent review remain; use the specific replay and checks in this matrix row. |
| `MI-009` | `S05-WAITER-CAP`, `S05-ADMISSION-002`, `S05-SHARING-002` | Keep a shared lookup running when a caller leaves | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-010` | `S05-ECS-001` | Select the most specific eligible ECS scope | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-011` | `S05-ECS-EXACT` | Keep exact-source entries distinct from covering answers | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-012` | `S05-ECS-AD-REQUEST` | Honour a warm AD request with signatures suppressed | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-013` | `S05-ECS-001` | Reuse a live narrow answer after the broader ECS entry expires | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-014` | `S05-ECS-ZERO-COLLISION` | Handle explicit client ECS source `/0` under a nonzero cap | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-015` | `S05-NATIVE-ECS-CAP0` | Reuse a signed zero-cap answer for an explicit source-zero client | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-016` | `S05-ECS-001` | Keep private client identity out of upstream ECS | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-017` | `S05-ECS-VALIDATION-WORK` | Measure the cost of forwarding public ECS prefixes across views | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-018` | `S05-NATIVE-ECS-INFER-SPECIAL`, `S05-ECS-CAP-REPLY`, `S05-ECS-V6-CAP-REPLY` | Limit inferred ECS disclosure and preserve capped reply fields | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-019` | `S05-ECS-VALIDATION-WORK` | Limit repeated validation work across two views | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-020` | `S05-ECS-001`, `S05-NATIVE-ECS-CAP0` | Apply a zero source cap to native UDP forwarding | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-021` | `S05-ECS-001` | Keep unsolicited ECS answers out of the unscoped iterative cache | The [recovery replay](../evidence/s05/iterative-recovery/README.md) verified 16 reads and 34 physical exchanges. The first client reused the second client’s repaired unscoped answer. S06 child tests passed twice. The original recovery comparison and independent review remain open. |
| `MI-022` | `S05-NEG-MINIMIZED-001` | Preserve NXDOMAIN discovered during QNAME minimization | Four daemons answered [52 adjacent queries](../evidence/s05/minimized-cache/README.md). NS NODATA left the sibling A eligible. All 32 warm reads preserved the signed data without peer requests. Original iterative comparison, release coverage and independent review remain open. |
| `MI-023` | `S05-FAILURE-001` | Reuse an answer from a plain retry after an EDNS timeout | [Native counters and late publication tests](../evidence/s05/retry-and-soa/README.md#plain-retry-misses) distinguish two joined signature misses from one expiry miss. Wider competing publications, decision coverage and independent review remain open. |
| `MI-024` | `S05-POS-EDE-ADMISSION` | Keep a valid A answer when one EDE is malformed | [Paired DoT and HTTP/2 trials](../evidence/s05/encrypted-options/README.md) compare nine cases, including the distinct BlockedCache behavior. Stale refresh, validation and independent review remain open. |
| `MI-025` | `S03-EDE-OPTIONS-COMPACT-VALID` | Preserve a valid EDE after a malformed one | [UDP and wire regressions](../evidence/s05/encrypted-options/README.md) preserve the exact ordered survivors with a valid EDE first and unrelated options on both sides of removals. Compiled mapping and independent review remain open. |
| `MI-026` | `S05-FORWARD-002`, `S05-MULTI-EDE-BOUND` | Return a TCP error when combined diagnostics exceed the DNS message limit | Partial: EDE fitting reports omitted options without retaining text. Regressions cover both completed-failure orders and just-below, exact-limit and over-limit sizes. Pinned-server comparison and independent S05 review remain open. |
| `MI-027` | `S05-STALE-001`, `S05-NEG-ADMISSION` | Admit a negative answer only with a covering SOA | [Paired early and delayed trials](../evidence/s05/retry-and-soa/README.md#soa-ownership-during-refresh) check SOA ownership. A Rust pool regression also verifies replacement after retry. The equivalent original single-cache sequence, other routes and review remain open. |
| `MI-028` | `S05-ECS-001` | Scale ECS lookup as scope counts grow | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-029` | `S05-CACHE-MAINTENANCE-001`, `S05-NATIVE-EXPIRED-EVICTION` | Keep a live answer within a two-entry cache limit | Partial: native expiry-reclamation and FIFO-eviction counters are implemented, with assertions inside and outside the 16-entry scan window. Scoped cleanup and stale behavior are covered by existing cases; publication-cost and memory checks plus independent review remain open. |
| `MI-030` | `S05-CACHE-ADMISSION-001` | Keep hot answers cached during one-off query bursts | [Eight release pairs](../evidence/s05/integrated-forwarder-68857437/README.md) retained the 736 versus zero result. The library comparison covered four cache sizes. Representative contention and independent review remain open. |
| `MI-031` | `S05-STALE-REPLY-TTL` | Set client-facing stale TTL independently of refresh timing | The [configured TTL replay](../evidence/s05/stale-ttl-d465cf5e/README.md) found 36 differences in 108 paired replies at 0 and 7 seconds. Measure downstream retention after recovery and review the range difference. |
| `MI-032` | `S05-STALE-001`, `S05-STALE-002` | Preserve signature validity while serving stale data | The [outage comparison](../evidence/s05/signed-original-90402015/README.md#outages-and-signed-answer-shapes) found different behavior at signature expiry. Compare direct addresses separately from CNAME and MX responses with signatures still valid. Independent review remains open. |
| `MI-033` | `S05-STALE-002` | Keep an eligible stale answer through an incomplete refresh | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-034` | `S05-STALE-002`, `S05-ECS-001`, `S05-STALE-ZERO-DENIAL` | Preserve a signed denial’s zero TTL over IPv6 DoT and DoH/2 | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-035` | `S05-NEGATIVE-SEMANTIC`, `S05-VALIDATION-002` | Reject a signed NSEC denial that contradicts the query | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-036` | `Q040`, `S05-VALIDATION-002` | Cap a fresh denial at signature expiration | At [exact expiration](../evidence/s05/signed-original-90402015/README.md#ttl-and-signature-boundaries) Rust authenticated with TTL zero and refetched. Technitium returned TTL 60 twice. Review the difference independently. |
| `MI-037` | `Q040`, `S05-VALIDATION-002` | Reuse signed denial proofs across related questions | The [handoff](../evidence/s05/denial-handoff/README.md) exercised the remaining 26 ordinary questions without new acceptance credit. Review the differences and scope gaps before trialling aggressive proof reuse. |
| `MI-038` | `S05-VALIDATION-TTL-CAP`, `Q040` | Bound DNSSEC validation reuse by received and signature lifetime | The [pinned controls](../evidence/s05/signed-original-90402015/README.md#ttl-and-signature-boundaries) measured ordinary caching. Match forced eviction and reuse budgets before comparing validation-cache lifetimes. |
| `MI-039` | `S05-CACHE-ADMISSION-001` | Restore usable cache entries after restart | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-040` | `S05-PQ-DNSSEC-001`, `S05-PQ-DNSSEC-002` | Authenticate valid algorithm-18 and algorithm-19 answers | The `efba5055` replay passed twice across 42 integrated workloads. Pinned-original comparisons for this runtime and independent review remain open; see the [source-bound replay summary](../evidence/s05/PQ-DNSSEC-REFRESH-EFBA5055.md) and matrix row for exact checks. |
| `MI-041` | `S05-PQ-DNSSEC-001`, `S10-RECOVERY-001` | Sign and serve an algorithm-18 zone | Open: S05 fixture comparison remains; online signing and presigned import are deferred to S10. |
| `MI-042` | `S05-PQ-DNSSEC-001`, `S05-PQ-DNSSEC-002` | Validate algorithm-18 chains through independent peers | The Rust suite passed twice at `efba5055`; matched independent-peer comparison and review remain open. See the [source-bound replay summary](../evidence/s05/PQ-DNSSEC-REFRESH-EFBA5055.md) and matrix row for exact checks. |
| `MI-043` | `S05-PQ-DNSSEC-002` | Require a valid PQ path where an authenticated DS advertises it | The `efba5055` policy replay passed twice across 55 scenarios. Matched pinned-original comparisons across DS changes and independent review remain open; see the [source-bound replay summary](../evidence/s05/PQ-DNSSEC-REFRESH-EFBA5055.md) and matrix row. |
| `MI-044` | `S05-PQ-DNSSEC-001`, `S05-DNSKEY-REUSE` | Reduce upstream key lookups for authenticated denial | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-045` | `S05-PQ-DNSSEC-002` | Explain cached results after a parent DS change | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-046` | `S05-PQ-DNSSEC-002` | Forward compact algorithm-19 denial proofs that downstream resolvers can validate | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-047` | `S05-PQ-DNSSEC-002` | Validate algorithm-19 key rollover | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-048` | `S03-PQ-TLS-005` | Enforce and observe hybrid encrypted DNS | Open: S03 replay, matched comparison or independent review remains; see this matrix row for the exact check. |
| `MI-049` | `S05-FORWARD-004` | Pad explicit encrypted upstream DNS messages | [Unsolicited padding fixed](../evidence/s05/encrypted-options/README.md#unsolicited-padding). The four explicit combinations and two native controls pass on both DoT and HTTP/2. Independent review remains open. |
| `MI-050` | `S03-PQ-TLS-006` | Avoid an extra TLS handshake flight while retaining classical compatibility | Open: S03 replay, matched comparison or independent review remains; see this matrix row for the exact check. |
| `MI-051` | `S07-XFR-001` | Preserve Technitium private records | Deferred to S07: implementation and acceptance remain behind the current S05/S06 review gate. |
| `MI-052` | `Q049`, `S06-PUBLISH-001`, `S06-PUBLISH-002` | Review and approve exact zone changes before publication | Open: S06 integrated compatibility and publication review remain; Q049 is not closed. |
| `MI-053` | `S07-REFRESH-002` | Schedule secondary refresh near expiry | Deferred to S07: implementation and acceptance remain behind the current S05/S06 review gate. |
| `MI-054` | `S09-API-005` | Edit individual record sets through an API | Deferred to S09: implementation and acceptance remain behind the current S05/S06 review gate. |
| `MI-055` | `S10-RECOVERY-001` | Avoid retiring a signing key before its replacement is usable | Deferred to S10: implementation and acceptance remain behind the current S05/S06 review gate. |
| `MI-056` | `S04-LISTS-001` | Keep filtering active after an empty or wholly invalid HTTP 200 | Open: S04 evidence/review or S09 transaction integration remains; see this matrix row for the exact check. |
| `MI-057` | `S04-EXPLAIN-001`, `S04-EXPLAIN-002` | Explain which filtering rule applies to a client and query type | [Local saved policy check](../evidence/s04/policy-ef475e9c/README.md) implemented. The paired syscall runs recorded zero upstream sends. Independent review, S08 history and S09 management integration remain open. |
| `MI-058` | `S04-IMPACT-002`, `S08-ORIGIN-001` | Explain a complete dispatch path | Open: S04 feed evidence remains connected to future S08/S09 implementation and API integration. |
| `MI-059` | `S14-PACKAGE-001` | Verify installed Linux service lifecycle | Deferred to S14: implementation and acceptance remain behind the current S05/S06 review gate. |
| `MI-060` | `S08-ORIGIN-001`, `S08-ORIGIN-002` | Distinguish a local block from an upstream answer | Deferred to S08: implementation and acceptance remain behind the current S05/S06 review gate. |
| `MI-061` | `S09-REVERT-002` | Normalise and apply partial configuration edits | Deferred to S09: implementation and acceptance remain behind the current S05/S06 review gate. |
| `MI-062` | `S11-RESERVATION-002` | Reconcile DNS with DHCPv4 leases | Deferred to S11: implementation and acceptance remain behind the current S05/S06 review gate. |
| `MI-063` | `Q047`, `S04-LISTS-001` | Preserve group and list edits during a feed refresh | Open: S04 evidence/review or S09 transaction integration remains; see this matrix row for the exact check. |
| `MI-064` | `S08-ORIGIN-001`, `S08-ORIGIN-002` | Keep private query history within declared limits | Deferred to S08: implementation and acceptance remain behind the current S05/S06 review gate. |
| `MI-065` | `S09-REVERT-001`, `S09-REVERT-002` | Explain why a setting cannot be edited or needs activation | Deferred to S09: implementation and acceptance remain behind the current S05/S06 review gate. |
| `MI-066` | `Q045`, `S03-UDP-LINK-LOCAL` | Reply from the queried link-local IPv6 endpoint | Open: S03 replay, matched comparison or independent review remains; see this matrix row for the exact check. |
| `MI-067` | `S05-MULTI-CAP` | Select a forwarding rule from a large group | Open: S05 comparison, regression or independent review remains; see this matrix row for the exact check. |
| `MI-068` | `S15-IO-001` | Verify timed warm-cache reads | Deferred to S15: implementation and acceptance remain behind the current S05/S06 review gate. |
| `MI-069` | `S05-CACHE-ADMISSION-001` | Bound the cost of giving hot entries a second chance | [Bounded SIEVE](../evidence/s05/sieve-pressure-7d5d2f89/README.md) passed the local paired p99 criterion and byte-pressure tests. Review the changed victim order and qualify concurrent latency. FIFO remains the default. |
| `MI-070` | `S05-FAILURE-001`, `S05-FORWARD-002` | Retry a peer that failed a question | Candidate behavior is covered by the [source-bound adaptive-health report](../evidence/s05/adaptive-health-regressions-46a36532.json): real DoH/2 and DoQ peer controls exercise confirmed post-send timeouts, cancellation, pooled and one-shot connections, and recovery with per-question backoff enabled and disabled. Pinned-original timeout comparison, matched-load peer work and independent review remain open; see the matrix row for the exact follow-up. |
| `MI-071` | `S05-SHARING-001` | Share mixed-case unsigned A questions | In the [opaque EDNS comparison](../evidence/s05/RESOLVER-MULTI-TARGET-SHARING.md#distinct-opaque-edns-options), Technitium stripped the options and shared a worker. The [Rust daemon](../evidence/s05/resolver-multi-target-option-sharing-candidate.json) forwarded the distinct options separately. Review `S05-MULTI-SHARE-STRICT` and compare signed requests and same-client policy views with the pinned server. |
| `MI-072` | `S03-DOH-001`, `S03-DOH-NO-STORE`, `S03-DOH-002` | Prevent cross-view reuse of DoH replies | Open: S03 replay, matched comparison or independent review remains; see this matrix row for the exact check. |
| `MI-073` | `Q046`, `S01-RESOURCE-001` | Consolidated resource budget reporting | Partial. The [Q046 pair](../evidence/material-improvements/candidate-resource-comparison.json) binds two Rust captures to `5e35e376`, maps 13 fields across configured UDP/DoT and the deadline schedule, and rejects 25 candidate plus 14 pinned-original controls. It keeps the original observer revision distinct from the current candidate. Native reports distinguish expiry reclamations, FIFO evictions and plain retry miss reasons; the multi-peer regression counts omitted EDE diagnostics once. The corrected [iterative observation](../evidence/material-improvements/original-resource-reporting/README.md) still lacks independent review. Hickory/default-pool and other unmeasured owners, decision coverage and S01 acceptance remain open. |

No recommendation row is accepted by this increment. Evidence-only rows remain open because their comparisons or reviews have not been performed here; future-slice rows remain deferred under the architecture gate. The source matrix retains the concrete observation and check details. The current candidate does not claim matrix-wide completion.

The [schema 4 authority handoff](../evidence/s06/authority-handoff/README.md)
was captured again at `ddabd54e`: 212 fresh processes cover resource reports,
shared cancellation, view isolation, online approval, catalogue publication
and stale referral recovery across twelve native positions. The
[Q040 complement](../evidence/s05/denial-handoff/README.md) was also recaptured:
52 fresh processes, 142 resolver replies and 142 interleaved local authority
controls. Both reports pass their source-bound checks on the `b272ca45`
runtime. Their product findings and independent review remain open. Other
affected campaigns require their own fresh replay; these two passes do not
qualify the complete matrix.
