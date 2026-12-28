# Rust-native Technitium DNS architecture and implementation plan

**Revision 0.38** · 28 December 2026 · [Slice gates](#5-implementation-slices-and-release-gates) · [Resolver verification](#s05-verification-and-s06-handoff)

**S01 and S03–S06 remain open.** The [S03 acceptance](../evidence/s03/EXIT.md) covers the original transport scope. Q045 awaits independent review of the [link-local UDP reply source](../evidence/s03/Q045-REVIEW-HANDOFF.md). The [S05 handoff](#s05-verification-and-s06-handoff) records the completed replays and remaining integration checks. Repeat the [S06 integration checks](../evidence/s06/EXIT.md#reproduction-and-handoff) before advancing to S07. The new S01 resource and S04 feed-generation extensions require the review recorded in the [material-improvement tracker](Technitium-Material-Improvements.md). Q040 tracks independent signed-denial review in S10.

[Behaviour questions](Technitium-Rust-Behaviour-Questions.tsv) · [Verification protocol](#6-behavioural-verification) · [Decision coverage](Technitium-Rust-Decision-Coverage.md)

The [source audit](Technitium-Rust-Source-Audit.md), [file ledger](Technitium-Rust-File-Audit.tsv), [API inventory](Technitium-Rust-API-Route-Inventory.tsv) and [RFC inventory](Technitium-Rust-RFC-Inventory.tsv) describe the audited snapshots. Keep those historical records separate from implementation results.

The [OxiDNS comparison](Technitium-Comparative-Matrix.md#oxidns-supplement) covers the Linux UDP listener, forwarding index and warm-cache checks. The [EtchDNS comparison](Technitium-Comparative-Matrix.md#etchdns-forwarding-comparison) covers explicit forwarding, cache eviction and shared work. The [Xray-core supplement](Technitium-Rust-Source-Audit.md#xray-core-source-supplement--23-december-2026) traces the DoQ and native cache changes. The [Pi-hole supplement](Technitium-Rust-Source-Audit.md#pi-hole-stable-release-supplement--20-december-2026) informs the later operations plan.

## 1. Decision

Build a GPL-3.0-or-later **Rust-native modular monolith with an explicit compatibility boundary**. Use selected Hickory crates beneath internal adapters. Do not fork the entire Hickory server, port the C# class hierarchy or put every application in a microservice. Avoid unnecessary reimplementation of DNS wire parsing, TLS, QUIC or cryptographic primitives. The high-value differentiators are Technitium-compatible orchestration, policy, zone models, persistence, management and cluster semantics.

Target Linux x86_64 first and ARM64 second. Defer the Windows tray and installer to the parity phase. Use Rust edition 2024 with **MSRV 1.99.1**. Set `rust-version = "1.99.1"` in `[workspace.package]` and `rust-version.workspace = true` in each member. Pin the project toolchain in `rust-toolchain.toml` and commit the lockfile. Resolve incompatible dependencies by selecting compatible releases or adjusting features. Keep the host default toolchain unchanged.

### Architectural choices and alternatives

| Decision | Preferred approach | Alternative and selection gate |
|---|---|---|
| DNS foundation | Hickory 0.26.4 Recursor and Resolver behind project adapters, with the [local patch sets](Technitium-Rust-Source-Audit.md#runtime-patch-supplement--20-december-2026) | Custom iterative resolver if demonstrable local delegation, view/ECS, DNSSEC/cache and forwarding requirements cannot be met without maintaining large forks |
| Runtime | Tokio; bounded tasks, bounded channels, async I/O | Multi-runtime or io_uring only after measured benefit and operational review |
| DNS transport | Portable sockets and one dispatcher for policy, authority and recursion | Keep the ordinary path after the [eight UDP adapter trials](Technitium-Comparative-Matrix.md#udp-batching). Require daemon measurements before adopting batching. Gate an optional Linux AF_XDP trial on [Q042](Technitium-Rust-Authority-Checks.md#q042-socket-performance-and-optional-acceleration). |
| State | In-process immutable read snapshots, serialized mutations; durable versioned state | A dedicated external database only if workload and transactional requirements warrant it |
| Policy | First-party typed rule modules, independent cache identity | Extension-based policy only for third-party capabilities |
| UI | Distinct administration UI and compatible management API | Keep API compatibility without promising visual identity |
| Apps | Native first-party modules; later WASM or supervised .NET IPC bridge | Full CLR hosting not a Rust-native target |
| Cluster | Preserve primary/secondary contract first | Mixed C#/Rust test mode, then versioned Rust-native protocol if incompatibility accepted |
| Deployment | One daemon, logically separate listener/control services; separately supervised optional extension worker | Split into multiple processes only when privilege/isolation boundary merits it |

## 2. Component dependency graph

```mermaid
flowchart TD
    C[DNS clients] --> I[Ingress transport + client identity]
    I --> DC[Optional DNSCrypt v2 codec]
    N --> DC
    I --> E[Request engine and hook dispatcher]
    E --> A[Authority and zone model]
    E --> P[Policy and group routing]
    E --> R[Resolver adapter]
    E --> H[Postprocessors and response shaping]
    A --> Z[Versioned authority snapshot]
    P --> V[Policy and view snapshot]
    R --> K[View-aware cache and single-flight]
    R --> N[Upstream transport adapter]
    R --> D[DNSSEC validation adapter]
    N --> HD[Hickory proto/net]
    D --> HD
    H --> I
    M[Management HTTP API + distinct UI] --> B[Authenticated command bus]
    B --> S[Transactional state and migration]
    S --> Z
    S --> V
    S --> K
    B --> CL[Cluster replication]
    B --> DHCP[DHCPv4 state machine]
    DHCP --> A
    E --> T[Telemetry and audit events]
    CL --> T
    B --> T
```

Arrows represent proposed component dependencies/data flow, not a reconstruction of every original branch. The engine is the only layer allowed to make final response-routing decisions. No upstream or app adapter owns global configuration. Keep domain model independent of HTTP, SQL, Hickory and plugin ABI.

### Proposed workspace

| Crate | Ownership / direct conceptual dependencies |
|---|---|
| `tdns-types` | DNS name, numeric type, RR, response provenance, errors, client identity, route/view ID. Small types and invariants; no I/O. |
| `tdns-wire` | Hickory proto adapter, private RR codec, opaque RR, EDNS/EDE/TSIG wire semantics, zone-file import/export. |
| `tdns-legacy` | Versioned .NET binary format readers/writers and ZIP backup migration. Depends on types/wire, never engine. |
| `tdns-config` | Schema, config validation, durable store and snapshot generation; secret refs rather than raw secrets in logs. |
| `tdns-dnscrypt` | Optional stamp, provider certificate, authenticated packet and client exchange code. The daemon owns socket admission and key reload. The resolver retains route selection and DNSSEC. |
| `tdns-transport` | UDP/TCP/DoT/DoH2/DoH3/DoQ, PROXY and interface binding; per-client limits, framing and deadlines. Own ingress and egress interfaces separately. |
| `tdns-authority` | Suffix index, zone/node/record metadata, local zone answers, delegation, wildcard, updates/transfers, secondary lifecycle. |
| `tdns-policy` | Global allow/block, advanced groups, regex and domain list parsing, conditional forwarding plans, shadow ECS replacement, split-horizon rule evaluation. |
| `tdns-cache` | RRset/provenance/negative/failure cache, prefetch/stale, cache browsing/export and single-flight. Never cache arbitrary client-transformed response without a complete view key. |
| `tdns-resolver` | Bounded shared work, caller deadlines, cache and per-view routes over Hickory. Keep authority, cache and transport interfaces narrow. |
| `tdns-dnssec` | Validation trust roots/policy and signing lifecycle in separate modules; vetted crypto providers. |
| `tdns-app-api` | Versioned typed hook interfaces and scoped host capability contracts. |
| `tdns-apps` | First-party app modules. Plugin manager binds sequence; optional external sandbox/IPC excluded initially. |
| `tdns-engine` | Request validation and dispatch, phase sequencing, recursion eligibility, routing decision, final response. |
| `tdns-observe` | Event schema, counters, EDE/reason diagnostics, bounded query-log queues, connectors and audit. |
| `tdns-auth` | User/group/permission store, sessions, API tokens, LDAP, OIDC, TOTP and legacy credential import. |
| `tdns-admin` | HTTP compatibility endpoints and distinct UI; authenticated typed management commands. Never uses private implementation mutation methods. |
| `tdns-dhcp4` | Lease/scope store and DHCP option codecs, state machine, local DNS updates through command interface. |
| `tdns-cluster` | Membership, catalog, certificate trust, versioned synchronization, staged apply, promotion. |
| `tdnsd` | Runtime wiring, configuration and listener lifecycle, signals, graceful shutdown, packaging. |
| `tdns-testkit` | Development-only replay, protocol comparators, controlled peers, clocks and benchmarks. Collect responses, peer calls and post-state independently. Keep the .NET runner outside the production dependency graph. |

Crate boundaries are provisional. Coalesce trivial crates into modules if ownership overhead exceeds benefit. Maintain dependency direction and forbid cycles. The logical model matters more than a specific crate count.

## 3. Request engine contract

Baseline source evidence A01–A05 drives this sequence:

1. Ingress performs framing, bounds, transport authentication, trusted proxy checks, endpoint identity, transport and client limits. Construct an immutable request context. No caller-supplied proxy metadata accepted without trusted ingress configuration.
2. Run ordered request-controller hooks at the corresponding upstream stage (including drop/refuse outcomes). Handle parse/name validation, TSIG and EDNS according to signed/unsigned path. Authenticated requests carry a typed TSIG key identity rather than a password.
3. Dispatch opcode/query type. UPDATE/NOTIFY/XFR use dedicated permissioned handlers. Standard query validates one IN question and appropriate special QTYPE handling.
4. Select the [authoritative namespace](Technitium-Material-Improvements.md#authority-views) by longest matching destination prefix, then longest client prefix. A view without `destinations` applies to any local address. An unknown destination cannot match an explicit destination selector. Use the default namespace only if no view matches. A matched view cannot fall back to default zone data. Consult local authority and authoritative app arbitration, respecting source behavior on complete answers and more-specific referrals. Authoritative outcome can be answer, negative, referral, conditional-forward intent, app intent or fallthrough. CNAME/ANAME/ALIAS follow-up resolution is bounded and retains context.
5. For recursive fallback/forwarding intents, apply recursion permission and the original branch behavior. Policy runs allow/bypass before block, with existing app ordering. Resolve using group-specific route and cache view. A private FWD resource must become a typed internal intention, not a blindly serialized external record.
6. Re-check CNAME targets where upstream policy requires. Preserve upstream blocking/provenance classification.
7. Run ordered postprocessors. Negotiate response EDNS, sign TSIG responses where applicable, truncate to UDP payload or stream it; emit observability after final outcome.

Model pipeline as explicit decisions rather than generic middleware. Differential tests must confirm the edge conditions (e.g. authority referral paths and TSIG branch) before declaring compatibility.

### Core interface sketch (illustrative, not compiled)

```rust
pub struct RequestContext {
    pub client: ClientIdentity,
    pub listener: ListenerId,
    pub transport: TransportKind,
    pub snapshot: std::sync::Arc<ConfigSnapshot>,
    pub deadline: std::time::Instant,
    pub trace: TraceId,
}

pub enum AuthorityOutcome {
    Answer(Response),
    Negative(Response),
    Referral(Delegation),
    Forward(ForwardPlan),
    InvokeApp(AppInvocation),
    Fallthrough,
}

pub struct ResolutionView {
    pub tenant_or_group: PolicyViewId,
    pub route: ForwardPlanId,
    pub validation: ValidationPolicyId,
    pub ecs: Option<EcsScope>,
    pub policy_generation: u64,
}

pub struct CacheKey {
    pub name: CanonicalName,
    pub rr_type: RecordCode,
    pub class: RecordClass,
    pub view: ResolutionViewKey,
}

pub enum ResolveFailure {
    Timeout,
    Overloaded,
    NoReachableAuthority,
    MalformedUpstream,
    ValidationFailed(ValidationReason),
    Cancelled,
    Internal(IncidentId),
}
```

Types are conceptual. In production, retain validation evidence and CD/DO response shaping; do not make CD an excuse to reuse bogus cached records as authenticated. Canonical names preserve case/display/wire information separately for case randomization and TSIG. Represent response flags and EDE separately from internal diagnostic codes. Absolute deadlines are propagated throughout nested queries; cap depth, CNAME hops, retries, outstanding work, stream sizes, NSEC3 hashing, memory and parser counts.

### Cache and group isolation

The existing advanced forwarding app uses shadow ECS for group cache separation. Represent this with explicit internal `PolicyViewId` and route/validation generation instead of conflating group identity with public ECS. Keep genuine upstream ECS source/scope separate. If the upstream response has no ECS option, retain public scope 0 across cold and warm replies even when the private view marker is more specific; record the pinned server's warm-scope difference under Q043. Preserve observed compatibility behavior, but never transmit private group markers by default. Share cached secure RRsets only where semantics are proven equivalent. Separate final user-policy synthesized responses from resolver caches. View changes and upstream/validation changes invalidate or segregate relevant namespaces. Do not blindly wrap a Hickory response cache that keys by Query; verify scope within each instantiation/adapter. For genuine ECS, select the longest eligible, unexpired matching scope within the same query tuple and view; record the pinned server's broader-scope selection as a conformance deviation under Q043. When a response scope is longer than its source prefix and that source is shorter than the configured maximum, admit it only as an exact-source fallback and keep the reported scope distinct from its storage prefix; Q043 records the pinned direct-cache and client-wire `/25` selection and `/24` reported-scope deviations. Bound cache by bytes plus entries, and independently bound in-flight work. Track cache age using monotonic time and persist necessary wall-clock metadata safely across restart.

Single-flight shares eligible raw resolution only. Waiter cancellation should not cancel work still needed by others. Foreground queries, prefetch, refresh and health checks have bounded budgets and explicit priorities. Durable cache is optional initially; choose a migration policy that can flush/rebuild cache without losing authoritative/config state.

Budget concurrent resolver work across transports. On an eligible same-view miss, join existing work within a separate waiter limit. Reserve capacity for a new lookup before exposing it to waiters. Keep the queue bounded and remove failed reservations. Give each caller its own deadline. Observe the worker until it completes or is cancelled, then release its slot. Preserve the local and cache paths when remote work is full. Derive overload responses and retry behaviour from Technitium captures.

### Storage and transactional changes

- Immutable versioned snapshots for authority/policy reads (candidate `arc-swap` or std-backed equivalent). Management writes construct/validate a candidate and commit atomically; publish only after durable acknowledgement. Separate dynamic lease and zone update writers with serialized transactional semantics.
- Choose one authoritative durable store (candidate SQLite with transactions and restrictive file modes) after testing write patterns, crash handling, export and backup. Avoid persistence on the hot path for ordinary query cache. Can use local files for replaceable blocklist/cache artifacts with bounded atomic staging. Do not assert SQLite is uniquely suitable or preselect a database schema before source-format inventory.
- Separate binary legacy parser from model. Decode independently versioned DC/WC/AS/CL/DZ/CZ/SC/LS and nested formats using bounded reads and explicit endianness/short-string rules. Produce a migration report for unsupported fields. Preserve exact original backup read-only, encrypted as appropriate. Import only into isolated candidate state. Do not overwrite or automatically export to existing C# config folder.
- API contract adapter maps request/response field names and compatibility error behavior without coupling to repository types. Require permission checks for every mutation and resource. Separate public DNS/DoH listeners from admin interface, TLS and credentials; no silent trust of reverse-proxy identities.
- Cluster sync: authenticated primary/secondary, monotonic generation, idempotent transfer, staging and conflict handling; matching legacy cluster wire format is an explicit milestone. Separate config sync from authoritative transfer, cache, DHCP leases and log data as the respective contracts demand. Avoid active-active state assumptions.
- DHCP lease changes and A/PTR updates use durable state plus an idempotent outbox/reconciliation contract if they span storage boundaries. DHCP disabled by default until tested.

### Applying configuration and recovering service

Treat accepted, persisted and active settings as separate observations. Record the intended change and last working settings. Validate candidate listeners and verify the serving endpoints before marking activation complete. If activation fails, restore the previous private binding and TLS policy where possible. Record any unresolved mismatch, including after a cold start. Keep this recovery state internal to the implementation and test harness. Preserve the v15 response contract subject to reviewed differences.

For cluster transfers, declare which fields are shared and which belong to the receiving node. Stage shared settings without replacing local listener or egress identity. Record a durable checkpoint only for applied state. Recovery must handle an interrupted write between settings and checkpoint and converge on retry. For DHCP, reconcile reservation ownership independently of lease expiry before deleting DNS records.

## 4. Dependency reuse assessment

The libraries below are candidates for evaluation. Each selected version and feature set must build with the locked graph on Rust 1.99.1.

**Migration tooling decision.** Borrow the record, replay and drift-checking ideas from [Rust Anything](https://github.com/erkamyaman/rust-anything/tree/v6.1.0/skills/rust-anything). The project owns its fixtures, comparators and acceptance rules. Exclude `rust-anything` from development, build, CI and runtime dependencies. No agent skill, MCP service, generated bindings or C# fallback is required. Run the original software separately in an isolated reference environment. The Rust service answers each test request itself.

**Verification design.** Adapt the distinction between [the origin and completeness of an observation](https://github.com/storytold/craft-anything/blob/d03b11f1a7361717001bfb235e186ab22a7fb4e8/crates/evidence/src/lib.rs#L203-L226) and [the questions that still need evidence](https://github.com/storytold/craft-anything/blob/d03b11f1a7361717001bfb235e186ab22a7fb4e8/crates/evidence/src/unknown.rs#L27-L89) from Craft Anything. Its [handling of incomplete checks](https://github.com/storytold/craft-anything/blob/d03b11f1a7361717001bfb235e186ab22a7fb4e8/crates/ai/src/rebuild/self_check.rs#L133-L148) informs the acceptance rules below. The project owns the implementation. No Craft Anything installation, service or dependency is required.

**Coverage tooling.** Evaluate `rust-MCDC` separately on small, compiled examples. Keep it optional. Neither a private checkout nor an instrumented compiler belongs in the daemon, Cargo dependency graph, ordinary CI or offline replay. Keep the candidate's Rust 1.99.1 build intact. Use separate build directories and record the actual instrumented compiler, collector, target and features. Follow the [tool evaluation criteria](Technitium-Rust-Decision-Coverage.md#tool-evaluation-and-acceptance) before relying on any measurement.

| Dependency | Use | Gate |
|---|---|---|
| hickory-proto | high-priority candidate for standard DNS wire/model and DNSSEC record primitives | Numeric private RR differences, compression, TSIG, unknown data, ECS/EDE, record/zone parser differential tests |
| hickory-net | candidate for upstream transports with controlled features | proxy protocol, SOCKS/HTTP proxy routing, source bind, interface, connection reuse, retry, TLS/QUIC/H3 semantics |
| hickory-resolver with recursor feature | selected route-local iterative and upstream engine inside project-owned S05 orchestration | source injection/cache/delegation contracts, view isolation, DNSSEC validation, NTA/anchors, RFC9520, QNAME minimization, resolver work bounds and traceability |
| hickory-server | use as reference/test peer and potential focused components | architecture mismatch for zone types, app orchestration, API, cache/policy; no whole-server dependency by default |
| Tokio/rustls/quinn/h2/h3 | runtime and network candidates already visible in Hickory manifests | use minimal unified feature set; platform/build/security and interop tests |
| aws-lc-rs (Hickory main) and crypto-provider candidates | reviewed cryptographic provider, no new cryptographic primitives | selected stable crate/provider algorithm coverage, MSRV, build/licensing review, side-channel and key-lifecycle assurance |
| axum, serde, tower, arc-swap, rusqlite | proposed management/config/snapshot/persistence choices | prototype API/persistence concurrency; source audit does not prove suitability |
| [technitium 0.4.0](https://docs.rs/crate/technitium/0.4.0) | Optional interoperability client in a separate test workspace | Verify its locked build on 1.99.1 and compare its requests with independent HTTP cases on both servers. Keep client types, defaults and retries out of `tdns-admin`. |
| ipnet, regex or trie alternatives | address/policy index | prove longest match, regex parity (including .NET syntax differences), bounded CPU/memory |
| tracing + structured metrics | observability | classify EDE/upstream errors, privacy filtering, bounded labels/cardinality, export/query conventions |
| wasmtime or supervised CLR sidecar | future external app compatibility | resource capabilities/security review; no promise of automatic DLL compatibility |

**Comparative sources.** Use the [DNS test designs](Technitium-Rust-DNS-Checks.md) inspired by Pi-hole, AdGuard Home, TelltaleDNS, Numa and Unbound. Keep all five outside the dependency graph. Retain the Technitium policy order, cluster semantics and management API. The paired reference determines observed compatibility.

Use [pfSense and OPNsense scenarios](Technitium-Rust-Operational-Resilience.md) to test operational behaviour. Keep the existing transport, DHCP and primary-secondary architecture. This introduces no firewall management, CARP, pfsync or Kea dependency.

The [MTL verifier candidate](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md) extends
Q044 with independent VeriSign vectors, OpenSSL/PyCryptodome DNS wire fixtures,
response-wide ladder resolution and per-validator bounded ladder caches.
The [live MTL fork trials](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#live-verisign-fork-comparison) passed for signed A, altered A and authenticated denial. The [renderer at `72ac421`](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#response-local-ladder-deduplication) deduplicates ladders and passes a downstream validator check. The [five-phase ZSK replay](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#live-zsk-rollover) covers a fixed KSK and DS. The [KSK replay](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#live-ksk-rollover) covers a changing parent DS and a resolver restart during overlap. Independent review remains open.
[Current algorithm and policy results](Technitium-Rust-PQ-DNSSEC.md#current-status)

Subsequent PQ work includes
independent require-PQ policy review in S05, negotiated-group telemetry in S08,
certificate rotation in S09/S14, signing and rollover in S10, and measured
cross-product interoperability and resource budgets in S15.

The opt-in advertised-PQ policy connects view configuration to forwarding and recursor validation. Two [55-scenario daemon runs](../evidence/s05/pq-dnssec-policy-68700e9.json) at `68700e9` cover default, conditional, iterative, DoT and conditional DoT routes, cold and warm views, CD, hybrid TLS and capped ECS. The adapter checks distinguish isolated named anchors from cases with a trusted enclosing parent. Mixed-zone transitions, rollover and independent review remain open. [Policy and named-anchor evidence](../evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md#isolated-named-trust-anchors)

### Resolver component decision

The [current backend decision](../evidence/s05/RESOLVER-BACKEND-DECISION.md) defines two production entry paths. `--resolver-config` uses `tdns-resolver::native::Service`: project-owned view selection, worker admission, deadlines, response cache, diagnostics and client replies around route-local Hickory 0.26.4 `Recursor` for explicit roots and `Resolver` for configured upstreams. A project-owned UDP connection under `Resolver` performs source and transaction checks and retries correlated incomplete TC replies over TCP; the [paired replay](../evidence/s05/RESOLVER-TCP-FALLBACK.md) records why this adapter is necessary. Their final response caches are disabled; the recursor still has bounded name-server and validation caches. Legacy `--upstream-udp` and `--forwarding-config` use the separate project-owned explicit-peer forwarder and scoped cache. The daemon rejects mixing the native and legacy resolver configurations. The explicit-peer path has opt-in `--forwarder-doh-reuse` for bounded HTTP/2 reuse, partitioned by policy view, route generation, TLS identity, source and endpoint; see the [candidate profile](../evidence/s05/DOH-CONNECTION-PROFILE.md). The opt-in `--tls-require-hybrid` policy now covers native DoT/DoH defaults, conditional and named routes and DoT/DoH ECS variants; [candidate evidence](../evidence/s05/NATIVE-TLS-HYBRID-CANDIDATE.md) records negotiated-group, certificate and fallback controls. Independent extension review and release qualification remain open. The [client comparison](../evidence/s05/RESOLVER-CLIENTS.md) and mock remain controls. Rerun the paired workloads when either adapter changes; a custom iterative engine or deep fork requires its own reviewed decision.

Explicit peers use FIFO eviction by default. `--forwarder-cache-sieve` gives fresh hits a second chance under the same entry and byte limits. Each admission [clears at most 256 visit marks](../evidence/s05/sieve-pressure-7d5d2f89/README.md) across all required evictions. With `--forwarding-config`, `--forwarder-question-backoff` tracks a peer’s failures for the same question and resolver namespace. Its retry window doubles from one second up to 30 seconds. The `--forwarder-health` option tracks endpoint health independently. Eligible unsigned A queries to multiple targets share work across changes in question case and ID. Distinct [opaque EDNS options](../evidence/s05/RESOLVER-MULTI-TARGET-SHARING.md#distinct-opaque-edns-options) keep requests separate. Each caller receives its own spelling and ID. [Forwarding trials and limits](../evidence/s05/ETCHDNS-FORWARDING.md)

**Adaptive explicit forwarding.** With `--forwarding-config`, use [`--forwarder-adaptive-health JSON_PATH`](../evidence/s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-c-forwarding-controls) in place of `--forwarder-health` to schedule multiple targets by observed latency and failures. The [profile](../crates/tdns-resolver/src/health/adaptive.rs) accepts at most 4 KiB of JSON and tracks up to 1,024 endpoint histories. It starts with a 50 ms delay for alternatives and bounds the adjusted delay to 5–250 ms by default. After three failures the default retry delay starts at one second and doubles up to 30 seconds. Recovery uses incoming work, with one active probe per impaired endpoint and two overall by default. No timer sends queries. Native routes still select one upstream per route. The [adaptive scheduler](../crates/tdns-resolver/src/health/adaptive.rs) drops expired failure history even when the retry deadline lies further ahead. For [per-question backoff](../evidence/s05/ETCHDNS-FORWARDING.md#s05-failure-001-and-s05-forward-002), a DoH/2 timeout counts only after the POST flushes through TLS. DoQ requires acknowledgement of the finished request stream.

**Encrypted listeners.** DoT, HTTP/2 DoH, DoQ, HTTP/3 DoH and optional DNSCrypt share [three admission limits](../evidence/s03/CLIENT-FAIRNESS.md). The defaults allow 128 connections, 128 requests and 128 resolver waiters overall, with 16, 16 and 8 per client respectively. Listener and resolver limits still apply. The peer address identifies the client. Dedicated trusted-PROXY and plaintext listeners retain their existing paths.

On Linux, [`SIGUSR1`](../crates/tdnsd/src/main.rs#L1017-L1028) writes [transport counters](../evidence/s03/TRANSPORT-COUNTERS.md) to standard error. With `--resolver-config` the daemon adds `resolver_counters version=1 mode=native` and [16 saturating counters](../crates/tdns-resolver/src/counters.rs) for native resolution. The process-wide transport block and resolver-configuration block have different owners and observation points; keep them separate when interpreting totals. `SIGUSR2` writes client-admission counts and also requests a bundle reload when a DNSCrypt listener is configured.

**Resource reporting (Q046).** Opt in with `--resource-report` to append [resource reports](Technitium-Material-Improvements.md#resource-reports) on `SIGUSR1` and report again at shutdown. The daemon budget uses version 3, the native resolver budget version 4, explicit-forwarder budgets version 3, and unmeasured resources version 2. Client admission retains version 1. Distinguish the configured native queue allowance and flight limit from sampled worker acquisition waiters. The [paired Q046 comparison](../evidence/material-improvements/candidate-resource-comparison.json) maps 13 fields and compares configured UDP and DoT on both resolver paths. [Ownership checks](../evidence/material-improvements/q046-ownership-follow-up.md) distinguish client disconnect, waiter expiry, flight retention, cache reuse and release. The [iterative observation](../evidence/material-improvements/original-resource-reporting/README.md) records a queued retry before release. Independent review, unmeasured owners and S01 acceptance remain open. The [shutdown check](../crates/tdnsd/src/main.rs#L1041-L1054) allows up to 100 ms for monitored work to settle. Check each resolver separately. A missing sample cannot establish zero usage, and quiescence does not establish process-wide socket cleanup.

**Upstream connections.** [Per-upstream settings](../evidence/s03/POOL-LIFECYCLE.md) bound connections, idle retention, idle timeout and age for explicit DoT, DoH and DoQ. For native TLS and HTTPS routes, [`connection_pool`](../evidence/s03/POOL-LIFECYCLE.md#native-route-configuration) opts into exclusive DoT and HTTP/2 leases. Omitting it keeps Hickory multiplexing. Configured native pools share a limit of 256 connections. Test concurrent workloads before enabling exclusive leases.

**Explicit DoQ forwarding.** With `--forwarding-config`, opt-in `--forwarder-doq-reuse` multiplexes exchanges over authenticated connections keyed by view, generation, endpoint, source and TLS identity. [Connection lifecycle settings](../evidence/s03/POOL-LIFECYCLE.md) bound connections, idle retention and absolute age. Retiring a session preserves admitted sibling exchanges. A closing endpoint retains capacity through Quinn draining. The registry holds at most 256 keys and defaults to 16 retained idle connections. The [view replay](../evidence/s05/doq-views-admission-refresh/README.md) and [earlier release observations](../evidence/s03/DOQ-CACHE-RELEASE.md) apply to their recorded builds.

The [historical native ECS boundary diagnostic](../evidence/s05/NATIVE-ECS-BOUNDARY.md) measured an ECS-disabled route reusing a global answer across two client ECS prefixes. Native UDP/TCP forwarders support opt-in scoped ECS and source privacy rules. [DoT and DoH/2 comparisons](../evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md) cover capped outbound ECS, cold client echo and covered warm reuse. Rust preserves the cold client's /32 where the original returns /24. Native DNSCrypt and iterative ECS remain rejected. The explicit-peer scoped cache remains a distinct path. The [paired original iterative capture](../evidence/s05/resolver-iterative-unsolicited-ecs-reference.json) accepted an unsolicited ECS leaf and served it warm across clients with validation off and on; the Rust iterative replay rejected it before global-cache admission. Keep the remaining view, validation and transport matrix open under Q043 and preserve bounded cache work and the existing transport contracts.

Without an enabled resolver path, recursion stays disabled. The native [default limits](../crates/tdns-resolver/src/config.rs) allow 64 workers, no queue, 512 waiters and 4,096 cache entries with a 16 MiB cache budget. Caller and worker deadlines default to 2.5 and 4 seconds respectively. Stale service and prefetch require explicit configuration.

**Native background work.** In [`limits`](../crates/tdns-resolver/src/config.rs), `foreground_reserved` defaults to zero. Prefetch and stale refresh share at most `workers - foreground_reserved` active workers. Each class also has a cap, `prefetch_workers` or `refresh_workers`. Omission allows up to `workers` and zero disables new work for that class. None of the three settings may exceed `workers`. Background work must acquire capacity immediately. Only foreground work can queue. Eligible callers can still join work for the same key within waiter limits. A caller leaving does not cancel the worker or revoke its right to publish within its deadline. The [one-worker comparison and three-worker replay](../evidence/s05/background-87ce2fb2/README.md) verified queue ownership, progress and publication under controlled load.

**Native stale replies.** Set `limits.stale_reply_ttl` to 0–86,400 seconds to control the advertised TTL independently of `stale_secs`, `stale_wait_ms` and `stale_retry_secs`. If omitted, the [pool](../crates/tdns-resolver/src/pool.rs) uses the remaining retry interval rounded up to seconds, or 30 seconds outside backoff. The [renderer](../crates/tdns-resolver/src/reply.rs#L532-L557) caps secure stale replies at the remaining signature lifetime and rejects expired cached signatures.

**Native validation reuse.** In [`limits`](../crates/tdns-resolver/src/config.rs), `validation_reuse_entries` defaults to zero. Set it to 1–256 to reuse authenticated positive DS and DNSKEY answers in [validating forwarding and iterative routes](../crates/tdns-resolver/src/backend.rs). Each route has a separate `validation_reuse_bytes` budget of 1 KiB–4 MiB, default 256 KiB. ECS variants of one route share the budget. The [cache](../vendor/hickory-net/src/dnssec/authenticated_cache.rs) requires the same trust anchors and policy and isolates views, routes and configuration generations. Unchecked lookups and live authority child bindings bypass it. New data and signature TTLs, remaining proof lifetime and signature validity all constrain reuse. The cache excludes denials, aliases and failures.

**Cached wire TTLs.** The [shared calculation](../crates/tdns-wire/src/ttl.rs) rounds each record's remaining lifetime to the nearest second, breaking exact ties toward the even integer. Apply the SOA minimum and signature limits where required. Keep expiry checks at the original deadline. A live answer can advertise zero during its final half second. The [Q046 comparison](../evidence/material-improvements/q046-ownership-follow-up.md#cached-reply-ttls) requires the full warm response, including TTL 59, after a 500 ms quiet window and a sample.

**Native cache pressure.** With `--resolver-config`, [`make_room`](../crates/tdns-resolver/src/pool.rs) enforces both entry and byte limits. When retention deadlines are out of order, it examines up to 16 positions from the FIFO head per admission. Entries past their TTL and permitted stale window go first. Any further eviction follows FIFO order. Ordered deadlines skip the scan. This policy runs automatically and is separate from the explicit-peer SIEVE option. [Admission and FIFO fallback](../evidence/s05/DOQ-REUSE-AND-CACHE-PRESSURE.md#s05-cache-maintenance-001)

### S05 verification and S06 handoff

The [recorded verification at `ba9cdf55`](../evidence/README.md#current-runtime-qualification) passed through S07 transfer checks. Subsequent source changes require [campaign requalification](Technitium-Material-Improvements.md#campaign-freshness). The [checkpoint](../evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md) records the integrated verifier stopping at the earlier forwarder capture. The [S05 queue](../evidence/s05/COMPATIBILITY-ADJUDICATION.md) tracks independent decisions separately. S05 and S06 remain open.

**Forwarding and cache.** The [earlier integrated replay](../evidence/s05/integrated-forwarder-a7330b6f/README.md) retained 32 signature differences per signed run. The [nine companion campaigns](../evidence/s05/RESOLVER-REPLAY-1024c3eb.md) matched all 32 caller-deadline and 56 retry-deadline reply pairs. The upstream DO flag differed in ten and 18 profiles respectively. Review those differences separately.

**Q027 recovery.** The [changed-CNAME correction](../evidence/material-improvements/README.md#ecs-stale-refresh-at-79e55d3b) passed four concurrent trials at the original 200 ms stale wait. The [cache-state replay](../evidence/s05/cache-state-a7330b6f/report.json) covered 13 schedules in 52 trials. After an incomplete referral, Rust retained the stale A answer where Technitium cached empty NOERROR. [Fresh replacement](../evidence/s05/resolver-stale-referral-recovery-a60e9b9.json) cleared retry in both deadline orders. The [configured TTL comparison](../evidence/s05/stale-ttl-d465cf5e/README.md) found 36 differences in 108 client replies at settings of 0 and 7 seconds. Review downstream retention and the [unrelated SOA case](../evidence/s05/retry-and-soa/README.md) separately.

**Remaining integration work.** Exercise shared work, cancellation, publication, cache charging and retirement with [resource reporting](Technitium-Material-Improvements.md#resource-reports) disabled and enabled. Repeat Q048 and Q049 with live authority before S05/S06 review. Review the [replayed DNSCrypt profiles](Technitium-Rust-DNSCrypt.md#local-branch-integration) against the compiled condition occurrences before accepting any pairs.

**Optional resolver controls.** [Authenticated validation reuse](../evidence/s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-b-reuse) and [adaptive forwarding](../evidence/s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-c-forwarding-controls) are opt-in. Repeat the signed, ECS and forwarding comparisons with each option off and on. The [paired DS replay](../evidence/s05/denial-corpus-647fc959/README.md) covers zero and shorter received data and signature TTLs with reuse off and on. The [pinned DS and DNSKEY controls](../evidence/s05/signed-original-90402015/README.md#ttl-and-signature-boundaries) measured ordinary client caching. Match eviction and reuse budgets before comparing validation-cache behavior.

**Ordinary DNSSEC denials.** The [three signed schedules](../evidence/s05/COMPATIBILITY-ADJUDICATION.md#ordinary-dnssec-denial-validation) exercised 71 of 97 Q040 corpus IDs. At [exact signature expiration](Technitium-Rust-Authority-Checks.md#q040-independent-dnssec-checks), fresh denials authenticated with TTL zero. The [Rust outage replay](../evidence/s05/stale-ttl-d465cf5e/README.md#exact-signature-expiry) withheld cached denials and stale addresses at equality. The [pinned comparison](../evidence/s05/signed-original-90402015/README.md#ttl-and-signature-boundaries) found that Technitium returned the fresh denial twice at TTL 60 with one leaf exchange. The [complementary handoff](../evidence/s05/denial-handoff/README.md) exercises the other 26 questions without new accepted-ID credit. The [iteration sweep](../evidence/s05/denial-handoff/README.md) distinguishes response hits from failure backoff across seven NSEC3 iteration counts. At `0ffdc971`, the separate [insecure-child control](../evidence/s05/insecure-child-control/README.md) verifies complete iterative unsigned-child lookup, parent-side DS provenance and checked/CD isolation. Bare-referral disposition, remaining variations and [independent review](../evidence/s05/RFC8198-REVIEW.md) remain open. RFC 8198 synthesis remains disabled.

**Previous comparisons.** The [nine resolver and authority replays](../evidence/s05/RESOLVER-REPLAY-4fc0c7d8.md) repeated the [accounting schedules](../evidence/s05/ACCOUNTING-REFRESH.md). Both worker deadline schedules matched all paired client bytes. The upstream DNSSEC OK bit differed ten times with the 6,000 ms worker and eighteen times with the 4,000 ms worker. The [separate captures at `f698fba4` and `a3b4dec1`](../evidence/material-improvements/README.md#combined-candidate-at-f698fba4) also retained their own build identities. Keep the [earlier timing overruns](../evidence/s05/ACCOUNTING-REFRESH.md#collection-limits) and the concurrent CNAME result visible for review.

<details>
<summary>Earlier forwarder, resolver and authority results by build</summary>

**Integrated forwarder.** The [build record](../evidence/s05/integrated-forwarder-9a58c9bb/build.json) binds the `65210f39` runtime, `9a58c9bb` UDP and encrypted ECS captures, and `eb62ec7f` signed authority replay. The daemon sources match across all three. The validation peer has a separate lockfile. Two runs each reproduced 109 ordered results with 47 local authority controls and 32 pending signature differences. Six signed DoT and DoH/2 profiles produced 512 replies and 256 observed cache selections. Sixteen TTL-zero denial publications preserved disjoint entries and removed covering entries. These results leave compatibility and independent review open.

At `cfcae463` the nine checks and the separate [explicit-forwarder replay](../evidence/s05/ETCHDNS-FORWARDING.md#release-replay-at-056dcffc) passed before the former integrated check stopped at `68700e9a`. The [adjudication record](../evidence/s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness) and [stock build correction](../evidence/s05/STOCK-BUILD-ISOLATION.md) identify the producers and rebuilt executables.

**Nine checks before the accounting replay**

| Check and producer | Verified observations | Remaining limits |
|---|---|---|
| [Native library lifecycle](../evidence/s05/native-waiter-lifecycle-client-admission-refresh/README.md) `1c88bd37` | 26 processes and 2,128 snapshots cover waiter limits 1, 2, 4 and 512, cancellation, independent deadlines and cache publication. | Library cancellation does not establish socket disconnect behaviour or encrypted-listener capacity. |
| [Paired caller deadlines](../evidence/s05/waiter-deadlines-admission-refresh/README.md) `9dc5d471` | 32 processes and 104 reply records cover four UDP/TCP caller pairings. A surviving caller and a warm read succeeded after the first timeout. | The worker budget was 6,000 ms. |
| [Default-worker retries](../evidence/s05/waiter-retry-deadlines-admission-refresh/README.md) `8f9330b9`, build `9dc5d471` | 56 processes and 176 replies cover both late-EDNS orders with a 4,000 ms worker and 2,000 ms callers. All 56 paired reply hashes matched. | Other cancellation schedules and representative load remain open. |
| [DoQ views](../evidence/s05/doq-views-admission-refresh/README.md) `8f9330b9`, build `9dc5d471` | Eight daemons matched 56 original replies. Each run used five connections by default or two with reuse, one per view. | Review capacity, draining and cancellation separately. |
| [Cache maintenance](../evidence/s05/cache-maintenance-admission-refresh/README.md) `8f9330b9`, daemon `9dc5d471`, library `1c88bd37` | Two daemons matched eight pressure replies and two local answers. Six library processes checked expiry, byte pressure and FIFO fallback. | Only the library tests inspect internal eviction decisions. |
| [Native routing and referrals](../evidence/s06/native-integration-admission-refresh/README.md) `8f9330b9`, build `9dc5d471` | 38 daemons produced 450 client observations. Each routing run included 80 cold/warm pairs. | Review six stricter forwarding refusals and two unbound child referrals separately. |
| [Legacy forwarding index](../evidence/s05/forwarding-index-current/README.md) `b34d9a0c`, verified at `decd26ab` | The index and prior scan matched 480 original selector observations per pass and 769 exchanges per daemon run, including peers, views and warm work. | Physical traffic used UDP with validation off. Mixed descriptors do not exercise TLS or validation. Reload and load tests remain open. |
| [Native cache admission](../evidence/s05/admission-cache-current/README.md) `939b4683`, builds `6733d6ad` | Eight daemons produced 48 client replies and 24 direct snapshots for covering and unrelated SOAs and valid and malformed EDEs. | Preserve the recorded differences. Repeat during stale refresh and on additional routes. |
| [Native cache state](../evidence/s05/cache-state-current/README.md) `3c390ff5`, stock build `6733d6ad` | 13 schedules, 52 isolated trials, 72 daemons and 108 snapshots cover ECS and view selection, alias denials, UDP/TCP fallback and stale replacement. | Source-port reuse and signed authority integration have separate evidence. |

**Explicit forwarder.** The [S05-A replay](../evidence/s05/ETCHDNS-FORWARDING.md#integrated-replay-after-s05-a) repeated the `056dcffc` eviction and retry schedules twice and passed 56 forwarding tests. Each run used four alternating FIFO/SIEVE pairs and two seven-step backoff schedules. SIEVE avoided all 736 repeat hot-name queries under pressure. Backoff avoided one repeat send to the failed peer.

The [pinned original](../evidence/s05/original-waiter-lifecycle/README.md) admitted all 513 callers in the largest trial. Capacity beyond that remains unknown. The [earlier cache and authority trials](../evidence/s05/cache-state/README.md) observed UDP source-port reuse, reconstructed the malformed-packet regression and exercised a working local zone in 47 daemons per signed run. The [explicit-peer diagnostic](../evidence/s05/RESOLVER-MULTI-EDE-BOUND.md#direct-explicit-peer-cache-state) covers oversized SERVFAIL.

</details>

The [S05 improvement ledger](../evidence/s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-a-controls) reports 129 passing resolver library tests, including six background-work and TTL regressions, and two daemon snapshot tests. Repeat [Q025–Q027](Technitium-Rust-DNS-Checks.md#q025--admission-under-load) with the new controls. Original comparisons, load tests, compiled decision coverage and independent review remain open.

<details>
<summary>Earlier replays by runtime change</summary>

| Runtime | Library lifecycle | Paired deadlines | Default-worker retry |
|---|---|---|---|
| First captures | [Waiter limits](../evidence/s05/native-waiter-lifecycle/README.md) | [Surviving caller](../evidence/s05/waiter-deadlines/README.md) | [Late EDNS](../evidence/s05/waiter-retry-deadlines/README.md) |
| Transport counters | [Library](../evidence/s05/native-waiter-lifecycle-counter-refresh/README.md) | [Daemon](../evidence/s05/waiter-deadlines-counter-refresh/README.md) | First capture above |
| Explicit pools | [Library](../evidence/s05/native-waiter-lifecycle-pool-refresh/README.md) | [Daemon](../evidence/s05/waiter-deadlines-pool-refresh/README.md) | [Retry](../evidence/s05/waiter-retry-deadlines-pool-refresh/README.md) |
| Encrypted routes | [Library](../evidence/s05/native-waiter-lifecycle-encrypted-refresh/README.md) | [Daemon](../evidence/s05/waiter-deadlines-encrypted-refresh/README.md) | [Retry](../evidence/s05/waiter-retry-deadlines-encrypted-refresh/README.md) |

The earlier [DoQ view](../evidence/s05/doq-views-lifecycle/README.md), [cache maintenance](../evidence/s05/cache-maintenance-lifecycle/README.md) and [routing and referral](../evidence/s06/native-integration-lifecycle/README.md) reports predate shared client admission. Use their captured builds for reproduction.

</details>

At `68700e9` the [DoQ and native cache comparison](../evidence/s05/DOQ-REUSE-AND-CACHE-PRESSURE.md)
covered S03 stream lifetime, S05 forwarding and admission, and S06 local authority under pressure.
[Release trials](../evidence/s03/DOQ-CACHE-RELEASE.md) covered peer refusal and recovery.
The [S15 loopback profile](../evidence/s15/DOQ-CACHE-PROFILE.md) and [loss and pressure trials](../evidence/s15/doq-cache-qualification/README.md)
record costs on the test host. Target qualification, release decision coverage and integrated acceptance remain open.

The same daemon repeated [admission](../evidence/s05/resolver-admission-cache-68700e9.json),
[unsigned TTL-zero denials](../evidence/s05/RESOLVER-STALE-ZERO-DENIAL.md#integrated-replay-at-68700e9),
[signed ECS](Technitium-Rust-DNS-Checks.md#q043--ecs-cache-scope-selection),
[minimized NS negatives](Technitium-Rust-DNS-Checks.md#s05-minimized-ns-negative-results)
and [DNSSEC interoperability](Technitium-Rust-PQ-DNSSEC.md#current-status).
At `b270ae2`, [stale recovery](../evidence/s05/resolver-stale-referral-recovery-b270ae2.json)
cleared retry on replacement in both deadline orders.

The [DO and signature comparison](../evidence/s05/do-signature/README.md) recorded
the original iterative response DO bit. Two signed-negative replays also ran
with local authority. When the original kept global validation on and the
conditional DoT or DoH/2 target had validation off, both servers returned DO=1.
Technitium returned only the A record. Rust also returned its RRSIG. With both
validation settings on, an insecure delegation took seven cold peer requests
in Technitium and eight in Rust.

In the [sequential plain-retry comparison](../evidence/s05/plain-retry-cache/README.md),
both servers reused the unsigned answer for DO=0. For DO=1, Technitium cleared
response DO and reused the answer. Rust preserved DO and repeated the EDNS
attempt and plain retry because the cached entry lacked signature capability.
These differences await independent review.

The [native zero-cap lifecycle matrix](../evidence/s05/native-zero-coexistence/README.md)
adds 128 stock/observer daemons with local authority. It verifies coexistence,
selection and independent expiry for unscoped and covering `/0` entries over
DoT/DoH2, both ECS families and validation modes. The matching 64-process
original comparison now records distinct source-zero answers, cold ECS
echo and nonvalidating DO/RRSIG fields. Broader Q043 gates, field-level
compatibility decisions and integrated acceptance remain open.

The [signed scoped TTL-zero denial comparison](../evidence/s05/signed-zero-denial/README.md)
adds 48 original/stock/observer processes over UDP, both ECS families and
validation settings. It verifies 288 resolver replies, 48 local-authority
controls and 96 cache snapshots from each server's observer. Original TTL 30,
capped client ECS and retained expired state differ from Rust TTL 0, caller
ECS and broad-scope removal. Both preserve the live sibling and refetch the
covered answer. Signature visibility, peer work and compatibility decisions
remain separately pending review; other Q043 routes and views remain open.

The [encrypted denial extension](../evidence/s05/encrypted-zero-denial/README.md)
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

The [integrated daemon at `f81a7e3`](../evidence/s05/ETCHDNS-FORWARDING.md#reproduction-and-review) includes the Linux wildcard UDP listener, the Advanced Forwarding index and the explicit-peer changes. The [replay peer lockfile](../tools/resolver-spike/Cargo.lock) changed at `726bd27`. Between those two earlier revisions the daemon sources and workspace lockfile stayed the same. The [offline verifier](../tools/reference/verify_evidence.py) checks those inputs against the recorded runs.

The earlier daemon repeated admission, recovery, signed ECS and the BIND, PowerDNS and MTL comparisons. With the updated peer, 360 minimized NS replies matched across two runs. The 42-workload algorithm and 55-scenario policy suites each passed twice.

The [wildcard listener](../evidence/s03/WILDCARD-UDP.md) and [forwarding index](../evidence/s05/FORWARDING-INDEX.md) changed the runtime at `e244d3d`. The [workspace run](../evidence/s15/WARM-CACHE-PEER.md) and [DNSCrypt refresh](../evidence/dnscrypt/SOURCE-REFRESH-OXIDNS.md) cover that candidate. The earlier [minimized NS correction and companion runs at `a3d859a`](../evidence/s05/RESOLVER-MINIMIZED-NXDOMAIN.md#refreshed-evidence) retain their original scope.

Runtime `72ac421` deduplicates signed ladders in outgoing algorithm-19 proofs. The [live fork rerun](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#response-local-ladder-deduplication) includes direct and downstream validation, truncated UDP and standalone TCP answers. The [five-phase ZSK replay](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#live-zsk-rollover) covers a fixed KSK and DS. The [parent DS transition](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#parent-ds-changes-with-a-warm-resolver) covers a mismatch and repair on the same live resolver. A six-publication replay covers child KSK overlap, retirement and repair.

For the earlier runtime `023c40b`, evidence commit `be50632` records
paired Rust runs of the 42-workload algorithm and 55-scenario advertised-PQ
policy suites, signed DoH ECS for both client address families and stale cache
recovery. The Rust suite counts and results apply to the individual recorded
runs. [Evidence commit](https://github.com/arthurianresolve/technitiumdns-rs/commit/be506324731ca0407314f2a42dbf6f9fdbffe3a8)

The [original Q027 review](../evidence/s05/EXIT.md#q027-stale-service) and
[signed stale rerun](../evidence/s05/SIGNED-STALE-RERUN-870DCBA.md) record
the earlier recovery schedules. The [stock and instrumented daemon replay at `37ae958`](../evidence/s05/Q027-OBSERVERS-37AE958.md)
matched the pinned C# failure schedule's two-second lifetime and peer work.
It observed expired-entry removal, caller-key failure backoff and fresh
recovery. The stale-referral observer measured active retry, then confirmed
replacement cleared it under both deadline orders. The DO difference in
the failure schedule and independent deviation review remain open.
The [observer and S06 replay at `4d00381`](../evidence/s05/Q027-S06-REPLAY-4D00381.md)
confirmed expired-entry removal and retry clearance under both deadline
orders. The offline checks now reject noninteger deadline intervals and
type substitutions in reply and cache-entry fields.
The [`380dab5` referral replay](../evidence/s05/RESOLVER-STALE-REFERRAL.md#current-source-bound-rerun-at-380dab5)
and [`e61150d` cache observer](../evidence/s05/resolver-stale-referral-cache-e61150d.json)
record the stale A and active retry after the incomplete referral.
At `aed7181`, the [stock and instrumented stale-referral
observer](../evidence/s05/resolver-stale-referral-cache-aed7181.json) repeated
the retained stale A and active retry state, then confirmed fresh replacement
and retry clearance under both deadline orders. The original empty-NOERROR
result still differs, and independent Q027 review remains open.

For Q043, `32ebddc` crossed IPv4 and IPv6 upstream DoH sockets with /24 and
/56 client ECS caps. The pinned server and Rust retained their observed
DNSSEC and cache behavior in all 192 stock replies. An instrumented Rust
build matched the stock replies and identified the entries returned by 96
lookups. The client-to-resolver leg used IPv4. A separate [BIND algorithm-18 replay](../evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#algorithm-18-with-ecs-and-two-policy-views) exercised both ECS families over IPv6 DoT and DoH with two policy views on one daemon. The [BIND cache observer](../evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#cache-entries-selected-by-the-two-views) identified 192 route-local entries across the same two views, including the strict diagnostic and ordinary authenticated answer. The subsequent [signed DoT overlap and expiry replay](../evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md#signed-overlapping-scopes-across-two-views) selected the narrow scope in both insertion orders and switched to the broad scope when it expired. The [encrypted follow-up](../evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md#signed-doh-overlap-and-exact-source-fallback) reproduced overlap and expiry over DoH and checked exact-source reuse and covering precedence over DoT and DoH. The [pinned signed scope comparison](../evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md#pinned-technitium-signed-scope-comparison) measured 208 replies and cache snapshots. It reproduced broader-scope selection and shorter exact-source reuse by the original. Independent deviation review remains open. The [algorithm-19 MTL-NSD replay](../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#native-dot-with-a-signed-parent-and-ecs) measured valid, altered-leaf and mismatched-DS outcomes for both ECS families over native DoT. A subsequent parent DS mismatch and repair exercised both ECS families across answer and failure expiry. Independent deviation review remains open.
[Signed DoH family matrix](../evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md#signed-ecs-across-upstream-address-families)

For Q044, the isolated named-anchor and trusted enclosing-parent controls
passed. The 42-workload algorithm suite retained its prior typed outcomes. The 55-scenario policy suite retained its client and warm-cache outcomes with fewer cold peer requests. [DS signal reuse](../evidence/s05/PQ-DNSSEC-DS-SIGNAL-999407E.md) The [PowerDNS Authoritative comparison](../evidence/s05/PQ-DNSSEC-POWERDNS-AUTHORITY.md) covers online signing and presigned zones in 18 independent trials. The [PowerDNS Recursor comparison](../evidence/s05/PQ-DNSSEC-POWERDNS-RECURSOR.md) reproduced the earlier Rust SERVFAIL on a signed CNAME to an absent target. At `244aff0`, Recursor and Rust authenticated NSEC and NSEC3 terminal denials. Cross-zone transitions, algorithm-18 rollover and independent policy review remain open. Integrated S05/S06 acceptance remains open across these cases.
[Algorithm suite](../evidence/s05/pq-dnssec-algorithms-380dab5.json)
· [Policy suite](../evidence/s05/pq-dnssec-policy-380dab5.json)
· [Named-anchor checks](../evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md#isolated-named-trust-anchors)

The earlier `cd5aa23` refresh records the 55 policy scenarios, TTL-zero denial
and timeout-fallback pairs, and the disposable late-plain observer at that
source. The verifier now includes vendored runtime patches and build settings.
[Historical policy runs](../evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md#hybrid-dot-and-ecs-policy-replay)

The [native TLS and S05 source refresh at `1dae11e`](../evidence/s05/NATIVE-TLS-AND-S05-REFRESH-1DAE11E.md) records 19 native replay pairs, signed-negative and iterative ECS pairs, two zero-denial/cache observation runs, signed ECS, and two algorithm-14–19 daemon runs. At that historical checkpoint, the global evidence verifier passed 226 comparator tests and 63 pending register/adjudication rows. This refresh adds no acceptance or independent approvals.

The [source-bound zero-denial pair at `e2b7d5e`](../evidence/s05/resolver-ecs-zero-denial-native-current-e2b7d5e/comparison.json) passed twice with the same typed client and peer outcomes as the [historical `63f278f` pair](../evidence/s05/resolver-ecs-zero-denial-native-current-63f278f/comparison.json). These clean-daemon replays do not observe internal cache state. The separate [publication observations at `fc8a9ac`](../evidence/s05/resolver-ecs-zero-denial-native-current-fc8a9ac/cache.json) remain historical evidence for two unsigned native UDP schedules; they do not establish state on the newer executable. Independent deviation decisions, current cache-state observations and integrated S05/S06 acceptance remain open. Raw export files stay outside Git under the [capture procedure](../tools/reference/README.md#q027-ttl-zero-ecs-denial-replay).

The [broader integration rerun at `ab72674`](../evidence/s05/INTEGRATION-2026-12-19-AB72674.md) recorded passing workspace checks, route and authority replays, child binding, two independent 33-case DNSSEC matrix runs, and paired signed-negative and iterative unsolicited-ECS checks. The [earlier failed matrix at `8e0773d`](../evidence/s05/INTEGRATION-2026-12-18-8E0773D.md) remains historical evidence.

The [20 December DNSSEC matrix rerun at `488f419`](../evidence/s05/INTEGRATION-2026-12-20-488F419.md) passed twice in isolated namespaces. Each run covered 33 paired daemon comparisons, 40 signed-stale phase observations and four extended validation cases against frozen reference data. This later evidence covers that matrix at its recorded source. The [22 December rerun at `f8589e4`](../evidence/s05/INTEGRATION-2026-12-22-F8589E4.md) repeated the same matrix twice with byte-identical logs. Q027 differences and full S05 acceptance remain open.

The [historical Q044 route probe `1535783`](../evidence/s05/PQ-DNSSEC-INTEGRATED-14-19.md) predates ML-DSA support. The [26-workload replay at `fc8a9ac`](../evidence/s05/PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md) remains historical evidence for DNSKEY/leaf expiry, signed denial and the shared DNSKEY RRset correction. The [32-workload dual-chain replay at `63f278f`](../evidence/s05/PQ-DNSSEC-DUAL-CHAIN-63F278F.md) passed twice after the reply-admission correction. It adds six mixed classical/PQ and PQ-only DS workloads without establishing an explicit require-PQ policy. A KSK-anchored BIND-to-Rust [resolver route](../evidence/s05/PQ-DNSSEC-BIND-RESOLVER-CANDIDATE.md) passes with AD and UDP-to-TCP retry. A [signed parent-DS adapter test](../evidence/s05/PQ-DNSSEC-BIND-DS-CHAIN-CANDIDATE.md) and [seven-scenario live parent-DS daemon route](../evidence/s05/PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md) pass. The latter observes ordinary any-valid A signature behavior even with only a PQ parent DS. Later trials below cover algorithm-18 rollover and cross-zone aliases.

The [historical Q044 rerun at `66f2fb9`](../evidence/s05/PQ-DNSSEC-32-WORKLOAD-66F2FB9.md) passed 32 DNSSEC algorithm workloads twice in isolated daemon processes. Its typed results equal the earlier dual-chain candidate. This refresh does not close Q044 interoperability, policy or integrated acceptance gates.

The historical [source refresh at `fc8a9ac`](../evidence/s05/PQ-DNSSEC-AND-S05-REFRESH-FC8A9AC.md) repeated the earlier native, signed-negative, iterative ECS and cache-publication checks. At that checkpoint, the verifier passed 226 comparator tests and 64 pending register/adjudication rows. The [historical `63f278f` record](../evidence/s05/PQ-DNSSEC-DUAL-CHAIN-63F278F.md) repeated 19 native replay pairs, signed-negative and iterative ECS pairs, and clean zero-denial observations after the reply-admission correction. Existing typed outcomes were unchanged. Those runs remain evidence for their recorded sources; they do not supply the broader integrated rerun after the later shared-pool corrections, refresh the historical cache instrumentation or approve deviations.

At `380dab5`, the [source-bound algorithm-14–19 record](../evidence/s05/pq-dnssec-algorithms-380dab5.json) and [advertised-PQ policy record](../evidence/s05/pq-dnssec-policy-380dab5.json) passed twice in isolated loopback-only process runs with byte-identical typed summaries. The [Local replay report](../evidence/s05/S05-SOURCE-REFRESH-380DAB5.md) records both builds and links the earlier `738fbd1` CI results. The 42-workload and 55-scenario typed outcomes match those runs; That replay covered the algorithm and policy suites. Later BIND runs covered rollover.

The [BIND algorithm-18 KSK rollover](../evidence/s05/PQ-DNSSEC-BIND-KSK-CB3C5CC.md) at `cb3c5cc` exercised a persistent native TCP daemon with advertised-PQ validation. Two isolated runs verified dual DS, cutover, retired-signature rejection, cached failure and recovery. The [encrypted follow-up](../evidence/s05/PQ-DNSSEC-BIND-KSK-ENCRYPTED-5FE8C5F.md) at `5fe8c5f` verified A, authenticated NXDOMAIN and NODATA through the same rollover over hybrid DoT and HTTP/2 DoH. The [NSEC3 replay](../evidence/s05/PQ-DNSSEC-BIND-KSK-NSEC3-0EAD5A3.md) repeated the same rollover over both transports. The [PowerDNS cross-zone comparison](../evidence/s05/PQ-DNSSEC-CROSS-ZONE-0EAD5A3.md) matched 120 typed replies across classical, PQ and unsigned zones. Two more isolated runs at `c1de0ef` matched 120 typed replies. The [mixed-view rollover](../evidence/s05/PQ-DNSSEC-BIND-KSK-VIEWS-921E83B.md) at `921e83b` confirmed separate cold upstream requests and warm reuse in ordinary and strict views on the same daemon. Rollover with divergent policy verdicts, Q040 peer work and independent review remain open.

The [DNSKEY reuse and source-bound S05 replay](../evidence/s05/S05-DNSKEY-REUSE-48BBEC4.md) repeats the mixed-view BIND schedule after response-local DNSKEY reuse. It records unchanged typed replies and reduced peer requests on authenticated denials. The [algorithm suite](../evidence/s05/pq-dnssec-algorithms-48bbec4.json), [advertised-PQ policy suite](../evidence/s05/pq-dnssec-policy-48bbec4.json) and stale-referral stock and observer pair were repeated at `48bbec4`.

The [S05 cache review](../evidence/s05/FAILURE-CACHE-REVIEW.md#late-plain-retry-after-a-complete-answer) records the `35982ed` late plain-retry cache correction, an `e2b7d5e` full-daemon race regression and historical source-bound timeout-fallback and TTL-zero denial pairs. The [paired pinned-original concurrent capture](../evidence/s05/resolver-timeout-fallback-concurrent-reference.json) observed one shared lookup for DO=0 and DO=1 callers, no second peer request, and the plain A32 on both cold and warm reads. The Rust daemon race regression passed after a pre-fix failure. A [disposable instrumented daemon pair at `c362780`](../evidence/s05/resolver-plain-late-cache-current-c362780.json) directly observed one fresh signature-capable cache entry after both publications in the one-slot schedule, without a plain entry. Review the split-flight peer work and DO=1 answer, broader cache schedules, MC/DC and integrated S05 acceptance independently.

The [S05 exit review](../evidence/s05/EXIT.md) records the tested build, comparison rules and reviewed differences. Its acceptance covers opt-in service in the isolated Linux tests at that recorded build. The [prior implementation-source rerun at `98fff65`](../evidence/s05/INTEGRATION-2026-12-18-98FFF65.md) includes the [native unsolicited-ECS response guard and bounded explicit-peer failure cache](../evidence/s05/NATIVE-ECS-BOUNDARY.md#unsolicited-peer-ecs-while-native-ecs-is-disabled) and the later mixed-failure correction; local and GitHub controls passed. Paired original UDP, TCP and DoT captures and the later [mixed-peer](../evidence/s05/resolver-ecs-unsolicited-multi-reference.json) and [all-invalid](../evidence/s05/resolver-ecs-unsolicited-multi-all-invalid-reference.json) two-target UDP captures measured admission of the invalid scoped answer. Independent review of the intentional Rust rejection remains open. A pilot still requires integrated authority acceptance, administration, telemetry and release qualification.

The [private-source UDP comparison](../evidence/s05/RESOLVER-ECS-PRIVATE.md#matched-rust-daemon-observation) records the explicit-private warm ECS and inferred TEST-NET upstream ECS differences. At `67341aa`, six process-bound publications across three schedules showed exact, unscoped entries. All 12 stock and instrumented daemon trials agreed on the client and peer outcomes. [Publication evidence](../evidence/s05/RESOLVER-ECS-PRIVATE-CACHE-OBSERVATION.md#source-bound-replay-at-67341aa)

The [DoT and DoH/2 ECS comparisons](../evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md) measured the upstream IPv4 /24 cap and covered warm reuse. Rust echoed the client’s /32 on the cold reply and the original returned /24. Rust set upstream DO on the nonvalidating route. The [signed HTTP/2 comparison](../evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md#signed-ipv6-ecs-over-http2) also measured the IPv6 /56 cap and Rust’s /128 echo. At `72ac421` the [strict-policy replay](../evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md#isolated-named-trust-anchors) covers isolated named anchors and authenticated enclosing-parent controls. The remaining route, source, view and validation matrix, direct cache metadata for other schedules, CNAME-negative deviation reviews and independent S05/S06 acceptance remain open under their linked cases.

The [signed encrypted ECS matrix at `3db1b1a`](../evidence/s05/RESOLVER-SIGNED-ECS-3DB1B1A.md) repeated 416 Rust replies and 208 pinned-original replies over DoT and DoH. It measured zero warm peer requests and verified the selected entries in both Rust policy views. The [signed encrypted zero-cap comparison](../evidence/s05/RESOLVER-SIGNED-ECS-ZERO-CAP-5747C30.md) also measured cold echo, signed scope-zero reuse and the pinned original's explicit source-zero refetch on both encrypted transports. The [signed ECS matrix at `d0e5bc0`](../evidence/s05/RESOLVER-SIGNED-ECS-MATRIX-6D93EFF.md#current-candidate-refresh-at-d0e5bc0) repeated 512 stock and instrumented Rust replies across overlap, exact-source and zero-cap schedules, with 256 direct cache observations. Q043 still has pinned-original differences, remaining route and validation schedules, and independent review open. The [source-bound replay at `48bbec4`](../evidence/s05/S05-DNSKEY-REUSE-48BBEC4.md) also repeated Q044’s 42-workload and 55-scenario suites.

The [CD/checked route comparison at `1f91ba09`](../evidence/s05/checked-ecs-routes/README.md) repeats valid and altered signatures across all 12 supported native route positions in both ECS families. It verifies 1752 workload replies from 292 original/stock/observer processes, including four matching original parent controls, with 600 original direct observations and 672 native snapshots. The unchecked/checked partitions and AD, ECS, EDE and peer-work differences are measured. Load, broader view/RRset combinations, IPv6 upstream sockets and independent decisions remain open; this adds no integrated acceptance.

</details>

| Question | Status | Evidence | Required follow-up |
| --- | --- | --- | --- |
| Q010 | resolved | [Concurrent view isolation](../evidence/s05/RESOLVER-VIEWS.md#dispatcher-review) | Repeat with native authority and verify each selected peer even when answers match. |
| Q025 | resolved | [Admission, queuing and memory](../evidence/s05/EXIT.md#q025-admission) and [encrypted-client limits](Technitium-Rust-DNS-Checks.md#q025--admission-under-load) | [S06 native admission](../evidence/s06/EXIT.md#q025-admission) covers local answers and publication. Repeat with foreground reservation and independent background limits. Size production workloads in S15. |
| Q026 | resolved | [Caller deadlines and retained work](../evidence/s05/EXIT.md#q026-shared-work) and [mixed-case sharing](../evidence/s05/ETCHDNS-FORWARDING.md#s05-sharing-001) | Repeat the [two worker budgets](Technitium-Rust-DNS-Checks.md#q026--client-deadlines-on-a-shared-lookup) with callers joining a background worker and leaving before publication. |
| Q027 | open | [Signed stale answers and retry intervals](../evidence/s05/RESOLVER-SIGNED-STALE.md), [TTL-zero refresh](../evidence/s05/CACHE-ADMISSION-REVIEW.md#pinned-ttl-zero-stale-refresh), [scoped denials](../evidence/s05/RESOLVER-STALE-ZERO-DENIAL.md) including [IPv6 DoT and DoH/2](../evidence/s05/ipv6-encrypted-zero-denial/README.md), [failure reuse](../evidence/s05/FAILURE-CACHE-REVIEW.md#pinned-original-comparison) and [both referral recovery deadline orders](../evidence/s05/resolver-stale-referral-recovery-a60e9b9.json) | Review [configured TTL differences](../evidence/s05/stale-ttl-d465cf5e/README.md) at zero and after failure. Compare [per-question backoff](../evidence/s05/ETCHDNS-FORWARDING.md#s05-failure-001-and-s05-forward-002) with the pinned server after a confirmed post-send timeout. Review differences in expired signatures, stale A versus empty NOERROR, TTL, ECS and DO. |
| Q033 | open | [Earlier forwarding review](../evidence/s05/EXIT.md#q033-forwarding-and-validation), [S06 overlays](../evidence/s06/EXIT.md#q024-and-q033-routing), [DoT SNI](../evidence/s05/DOT-SNI.md), [Rust selector diagnostic](../evidence/s05/FORWARDING-INDEX.md), [original/index/prior-scan comparison](../evidence/s05/forwarding-index-1024c3eb/report.json), [SIGHUP reload regressions and diagnostic](../evidence/s05/forwarding-reload-cd22bae4/README.md) and [DoQ view replay](../evidence/s05/doq-views-1024c3eb/report.json) | Compare [adaptive and fixed forwarding](Technitium-Rust-Operational-Resilience.md#q033--forwarding-precedence-and-validation). Reload under traffic now has nonvalidating UDP and authenticated DoT-to-UDP candidate coverage; DoH/2 and DoQ reload remain open. Explicit `dnssecValidation=true` remains unsupported and rejected by the forwarding adapter. Extend `S05-FORWARD-001` beyond the pinned-original nonvalidating UDP run. For `S05-FORWARD-005`, review session isolation, cancellation and peer capacity through draining. Repeat through live authority view selection and publication in S06. |
| Q043 | open | The [ECS guide](Technitium-Rust-DNS-Checks.md#q043--ecs-cache-scope-selection) distinguishes [exact-source reuse](../evidence/s05/exact-overlap-routes/README.md), [both publication orders in one view](../evidence/s05/broad-first-routes/README.md), [source classification and caps](../evidence/s05/special-source-cap-routes/README.md) and [broad expiry](../evidence/s05/broad-expiry-routes/README.md). The two-view trials verified [narrow-first overlap](../evidence/s05/overlap-views/README.md) and [source-zero expiry](../evidence/s05/source-zero-views/README.md) on IPv4 and IPv6 upstream sockets at all 12 positions. | Test held broad-first publication and negative transitions across views. Vary [source-zero](../evidence/s05/source-zero-routes/README.md) publication order. Repeat [static view checks](../evidence/s05/short-source-views/README.md) through reconfiguration, including [absent peer ECS](../evidence/s05/absent-peer-ecs-views/README.md). Review disclosure, echo, scope choice and [validation work](../evidence/s05/COMPATIBILITY-ADJUDICATION.md) separately. See [remaining Q043 checks](Technitium-Rust-DNS-Checks.md#remaining-q043-checks). |
| Q044 | open | [Positive original baseline](../evidence/s05/pinned-pq-positive/README.md), [algorithm and policy suites](Technitium-Rust-PQ-DNSSEC.md#current-status), [BIND mixed-view rollover](../evidence/s05/PQ-DNSSEC-BIND-KSK-VIEWS-921E83B.md), [PowerDNS comparison](../evidence/s05/pq-dnssec-powerdns-recursor-a7330b6.json) and [algorithm-19 KSK rollover](../evidence/s05/pq-dnssec-mtl-ksk-a7330b6.json). The [ECS request and denial controls](Technitium-Rust-DNS-Checks.md#signed-denials-and-validation-schedules) use classical signatures. | Review AD with DO clear. Exercise invalid cross-zone proofs and divergent policy decisions during rollover. Complete applicable original comparisons, decision mapping and independent review. |

Q009, Q010 and Q031 have [resolver reruns](../evidence/s05/EXIT.md#integration-reruns-and-discrepancies). The [S06 native reruns](../evidence/s06/EXIT.md#view-isolation-and-signed-forwarding) exercise the authority and view boundaries. Repeat settings activation in S09. For Q011 reruns, start with a cold RD-enabled query, then add a complete native answer. Require the authoritative RRset and AA flag, zero remote work and a working peer control.

### Authority and transport decisions

The [authority and transport checks](Technitium-Rust-Authority-Checks.md) cover 18 cases from the Knot DNS comparison. The [register](Technitium-Rust-Behaviour-Questions.tsv) records Q034–Q037 as resolved for eight cases in the [original S06 review](../evidence/s06/EXIT.md). The ten cases under Q038–Q042 remain open at S07, S10 and S15. The integrated S06 rerun still requires review. Keep the existing Technitium references for compatibility. Record Rust-specific requirements and optional interoperability observations separately. No dependency, service, production setting or previous acceptance record changes here.

1. Begin with Q011 and a working peer control. Stage zone changes against the last committed generation. Publish only validated, durable state. Track catalogue ownership separately from the DNS name.
2. Keep draft DELEG interpretation disabled by default. Preserve unknown data and prove ordinary referrals work independently. Recheck draft and registry changes before testing optional behaviour.
3. Reuse S02 and S03 adapters for bounded decoding and encrypted listener regressions. S06 is the first gate for the new cases. Keep earlier acceptance scoped to its original evidence.
4. Keep key recovery separate from signing authority. Use independently anchored DNSSEC evidence. Treat `kdig` as an optional diagnostic. Retain the socket implementation regardless of any acceleration experiment.

### Optional DNSCrypt transport

The [DNSCrypt implementation and verification plan](Technitium-Rust-DNSCrypt.md) defines separate S03, S04, S05, S09, S14 and S15 extension cases. Keep the existing Technitium scope and S07 sequencing. Enable the daemon with the dnscrypt feature. Use the existing socket limits and dispatcher after decryption. Keep cryptographic state separate from DNS response caches and bind discovery to a configured provider. The default daemon has no DNSCrypt runtime dependency. Record independent peer results separately from compatibility evidence.

The [loopback control panel](Technitium-Rust-DNSCrypt.md#local-management) is a second opt-in. The daemon reads role tokens at startup and routes public status and reload requests through the same bounded listener task that handles expiry and SIGUSR2. The offline provider seed stays outside the daemon. Under per-peer TCP pressure the shared accept loop yields once, reaps finished sessions and checks the same limits again. The [extension review](../evidence/dnscrypt/REVIEW.md) records burst loss and outstanding coverage work. Keep S09 and S15 acceptance independent.

## 5. Implementation slices and release gates

The [material improvement implementation tracker](Technitium-Material-Improvements.md) records the current S00/S01/S02 tooling, S04 feed-generation extension and S06 authority views and live local review. Q046–Q049 keep their new evidence and review obligations open. Historical acceptance retains its original scope. S07 sequencing is unchanged.

### Resolver checks at `d389ec6`

The [S05 handoff](#s05-verification-and-s06-handoff) tracks the later candidate. Keep the failed exchanges as regression inputs.

<details>
<summary>Failed exchanges, peer DO observations and replay requirements</summary>

[Verify](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50437885670/job/155626856258) stopped in the loopback service replay. The observer expected an empty OPT record with DO clear. [Resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50437885665/job/155626856263) reported differences in the authority or OPT section, RRSIG visibility and encrypted peer flags. The [DNSCrypt evidence check](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50437885632) passed independently.

1. Reproduce the failing exchanges on isolated peers. Record client DO and CD, validation mode, route, upstream DO, response flags and RRsets. Distinguish direct child authority traffic from recursive forwarding.
2. For `S05-UPSTREAM-DO`, the [paired original capture](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50446630139/job/155655053557) measured DO clear on 73 of 73 peer queries. The [recorded Rust candidate](../evidence/s05/resolver-native-route-do-candidate.json) set DO on all 73. Both had the same counts per peer. Compare the [native DO controls](../crates/tdns-resolver/src/native/do_tests.rs) and client replies separately. Correct the implementation or observer according to the observed contract. Keep intentional differences pending independent review.
3. Link the failing and corrected jobs. Repeat the daemon, signed, ECS and authority checks twice on one clean candidate. Record source, lockfile and binary digests, peer counts and remaining differences before reassessing S05/S06.

</details>

The file ledger maps source paths to proposed slices. S00 establishes the reference and the first testable contract before production coding. Each later slice adds cases for its own scope before implementing the corresponding behaviour. Close a slice only when its exit criteria and the [shared acceptance rules](#acceptance-and-upstream-changes) hold.

**S05/S06 integration.** The [66d7351f live handoff](../evidence/s06/authority-handoff/README.md) supplies two passes on that build for resource ownership, shared cancellation, authority views, online approval, catalogue lifecycle and 192 stale-referral route/TTL profiles. Q046, Q048 and Q049 retain independent review and original-comparison obligations.  The S05 and S06 exit reviews are historical records of their tested commits and scopes. Later resolver changes and the combined native authority path require fresh integrated review before advancing to S07. The remote S06 increment adds [explicit child bindings](../evidence/s06/AUTHORITY.md#delegated-child-lookups): one authoritative hop for an eligible recursive client, bound to the client's most specific view and the parent publication generation. The [paired replay](../evidence/s06/EXIT.md#referral-and-permission-differences) reports matching cold and warm child answers for that increment; unbound views retain direct referrals. The historical [source-`6cf6a41` candidate rerun](../evidence/s05/INTEGRATION-2026-12-18-6CF6A41.md) passed native routes, referrals, zone publication, decoding, signed child lookups, signed-negative and iterative ECS controls with 529 default and 534 DNSCrypt-enabled tests. Its machine-readable manifest retains commands, binary and log digests, including one failed helper setup attempt and its corrected reruns. Separate source-bound ECS, TC, CNAME, view, stale, waiter and late-UDP pairs are linked by the [adjudication queue](../evidence/s05/COMPATIBILITY-ADJUDICATION.md). These checks passed, but the rerun predates later resolver changes and is not current integrated acceptance. See the [open resolver questions](#s05-verification-and-s06-handoff) and the separate Q040 review in S10. Use the [deviation register](Technitium-Rust-Compatibility-Deviations.tsv) for current case dispositions and review status.

#### S05 and S06 candidate follow-up

The [route and cache trials](../evidence/s05/ROUTE-AND-CACHE-TRIALS.md) cover optional client admission and passive scheduling in S05. Keep both switches disabled by default. Cache restore remains an isolated experiment. Proof reuse depends on Q040.

The [DoT comparison](../evidence/s05/DOT-CONNECTION-PROFILE.md#bounded-sequential-reuse) covers the selected forwarding path only. Keep S05-DOT-REUSE pending. The [cache observations and publication checks](../evidence/s05/SCOPED-REFRESH-AND-PUBLICATION.md) cover a subset of Q027 and Q043 plus S06-PUBLISH-001. A matching test result does not approve any deviation. The figures below belong to their recorded revisions.

#### Integrated replay at `98bbd67`

<details>
<summary>Historical S05/S06 results, DNSCrypt failure and build identities</summary>

On 19 December 2026 the [signed resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50448174195/job/155659989019) passed both runs of 33 route scenarios. The observer retained 64 reads with an additional RRSIG across the two runs. Keep these differences under `S05-DO-UNVALIDATED-RRSIG`. The [Verify job](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50448174234/job/155659989265) passed the service, IPv6 ECS, held stale refresh, authority, publication, forwarding, admission, referral and source-binding replays twice. It then failed the separate DNSCrypt egress check on the nonvalidating peer DO expectation.

Each S06 pass matched 21 authority cases, 23 publication snapshots, 126 delegation replies and the fallback plus 80 cold/warm route pairs. Each view retained six stricter refusals. The unbound view retained two direct referrals. The bound view completed the child lookup and repeat. These are scoped observations. That replay left direct cache metadata and the full ECS route matrix outstanding. See the [S05 handoff](#s05-verification-and-s06-handoff) for later Q027 and Q043 evidence.

| Replay identity | Git object or SHA-256 |
|---|---|
| Source commit | `98bbd67ddd241cf3b156004d122d028bd3d648c1` |
| Crates tree | `5b629614c5e10e11fca485bcc17ed88c2e786900` |
| Workspace Cargo.lock | `a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934` |
| Default daemon | `5935e8d03701fa6f5fe5df8efc95a041e8bb3bbcceaf128a1ac4923f1b6fa25d` |
| Fixture-root daemon | `285c8afaf26e86dd519523a554ac00abecec714220f3de8b867bde595eb92295` |
| Signed peer | `11e85ce46cbc4aa433c5f919de37c10d1a390a51617cfb782c9929982c5039eb` |

</details>

The [S04 addendum](../evidence/s04/REVIEW-02.md) reconciles the H3 fixtures and Q022 retention checks; the original server’s internal per-feed check times remain unobserved. For every deliberate improved-behavior difference, implement the intended Rust result and a regression that exercises it. Record the exact field, independent original observation or explicit evidence gap, intended result, reason, case ID, implementation, regression and review status in the [compatibility deviation register](Technitium-Rust-Compatibility-Deviations.tsv). Keep the entry pending until the integrated candidate comparison and independent review are complete. The offline evidence verifier checks linked files, not behavioral coverage or approval. [Q038](Technitium-Rust-Authority-Checks.md#q038-updates-and-transfer-recovery) is the next S07 authority gate after S05/S06 integration review.

Use `open` for the current unaccepted work, `planned` for later work, `blocked` for a named unmet prerequisite and `accepted` only with a linked review record. Update this table and its supporting record together. Keep the evidence for any reopened slice, explain what changed and reassess dependent slices. A prototype or successful command alone cannot change a status.

The [`0ffdc971` transport inventory](../evidence/s03/current-refresh-0ffdc971/README.md) records four admission-option, four listener and three HTTP size candidate pairs. All eleven await independent review. The [separate review of `canonical_peer`](../evidence/s03/canonical-peer-condition-pairs.md#independent-review-disposition) accepted two daemon pairs for address-family and IPv4-mapped address handling. The [inventory review](Technitium-Rust-Decision-Coverage.md#transport-and-listener-evidence-at-0ffdc971) leaves the release-wide denominator open.

For Q045, the [Rust-only replay](../evidence/s03/current-refresh-0ffdc971/multi-interface-udp.json) checked 16 replies across two runs. The [paired captures](../evidence/s03/Q045-REVIEW-HANDOFF.md) at `4d2ce223` and `b044931f` matched all 16 client DNS response pairs per build. Rust preserved the queried endpoints. Each C# run used ephemeral IPv6 source ports. The cause of the source-address variation is unknown. The compatibility decision remains open.

The [`875966b3` inventory](../evidence/s03/current-refresh-875966b3/README.md) and [`f698fba4` inventory](../evidence/s03/current-refresh-f698fba4/README.md) are separate measurements. The latter repeated all 58 profiles and eleven candidate pairs. Its three compiled copies of the resource quiescence decision have no pair credit. The [three harnesses at `a7330b6f`](../evidence/s03/receive-harness-a7330b6f/README.md) replayed 40 profiles separately from the daemon inventory. Their ten proposed pairs await independent review. The [refresh at `26504c2d`](../evidence/s03/current-refresh-26504c2d/README.md) rebuilt the 3,335-occurrence inventory and repeated the CLI, listener, HTTP and quiescence campaigns. It records no accepted pairs or release denominator; independent review and S03 acceptance remain open.

The [23 December S00–S04 revalidation](../evidence/S00-S04-REVALIDATION.md) reproduced the 24 frozen TTL results, the Linux package and the codec checks. On the default Linux daemon built from `b83dc4c1`, all 373 transport cases ran twice under instrumentation and twice on the packaged MSRV build. The [primary S03 ledger](../evidence/s03/current/ledger.json) records 265 candidate pairs and 125 open slots. The [decision coverage review](Technitium-Rust-Decision-Coverage.md#dns-policy-and-resolver-decisions) counts 66 supplementary S03 transport candidates separately. The [shared-file ledger](../evidence/s03/current/shared-pairs.json) spans multiple owners and records 102 candidate pairs and 670 open slots. Of those open slots, 92 lack linked counters. The [EDE length campaign](../evidence/s03/current/EDE-OPTIONS.md) adds one source-slot candidate with separate pairs in both mapped retain copies. The [ECS length comparison](../evidence/s03/current/ECS-PATTERN-HARDWARE.md) overlaps an existing slot. The [construction review](../evidence/s03/current/ECS-CONSTRUCTION.md) leaves two unobserved outcomes pending independent review. Neither changes the totals. The [65-file release inventory](../evidence/s03/current/RELEASE-INVENTORY.md) covers 2,651 compiled slots. Independent review and the critical coverage denominator remain open.

The [S04 revalidation](../evidence/S00-S04-REVALIDATION.md#s04-policy) reproduced 13 test-build pairs. Four of five mapped release feed decisions had complementary outcomes. The daemon restored publication times and digests on restart. The [Q022 checks](Technitium-Rust-DNS-Checks.md#q022--partial-list-refresh) keep original clock evidence and concurrent S09 edits separate from those results.

| Slice | Status | Deliverable | Exit gate |
|---|---|---|---|
| S00 | [accepted](../evidence/s00/review-2026-12-15/ACCEPTANCE.md) | Build the matched .NET reference, record build provenance and licence/SBOM inventory, map source/API/RFC scope and capture the TTL pilot | Both projects build together with recorded source and assembly identities. Two captures agree on all 24 IDs and the comparator rejects all four negative controls. Review and freeze the results. Resolve Q001–Q007 and any further pilot requirements. |
| S01 | open | Rust workspace, daemon lifecycle, Linux test package, CI, lints, resource budgets and offline fixture reader | The [historical review](../evidence/s01/REVIEW.md) retains its original scope. The [resource-report extension](Technitium-Material-Improvements.md#resource-reports) reopens this gate under Q046. [Pinned-original telemetry](../evidence/material-improvements/original-resource-reporting/README.md) is available; compare current Rust reports and lifecycle observations, run locked workspace checks on 1.99.1, reconcile configured limits and observed ownership through cancellation and shutdown, and complete independent review. Offline self-tests must reject invalid evidence and distinguish no events from missing observation (Q008). Run the [offline API check](Technitium-Rust-API-Checks.md#offline-drift-check). Keep private administration defaults and unsupported measurements explicit. |
| S02 | [accepted](../evidence/s02/ACCEPTANCE.md) | TTL parser and formatter, DNS wire and private record codecs, suffix index and legacy reader skeleton | Replay the TTL pilot and independent boundary cases. Prepare the Q021 compressed SOA and response size fixtures. Verify private and unknown record bytes and binary version branches. Fuzz malformed inputs and reject panics. Compare the [TTL exercise](Technitium-Rust-Decision-Coverage.md#first-exercise-with-the-ttl-formatter) with actual Rust guards. Inventory legacy format decisions separately. |
| S03 | open | UDP/TCP/DoT/DoH/DoQ, request context and ordered hooks | The [original S03 review](../evidence/s03/EXIT.md) resolved Q009 ([recursion and call counts](Technitium-Rust-Decision-Coverage.md#first-dns-exercise)), Q021 (unsigned UDP and TCP replies) and Q031 (outbound source changes and reuse). Repeat Q009 in S05/S06, Q021 with signed replies and transfers in S07, and Q031 in S05/S09. Q045 requires review of the [wildcard UDP comparison](../evidence/s03/WILDCARD-UDP.md) and both [two-interface comparisons](../evidence/s03/Q045-REVIEW-HANDOFF.md). Review the [transport inventory and candidate pairs](Technitium-Rust-Decision-Coverage.md#transport-and-listener-evidence-at-0ffdc971) and the [`0ffdc971` refresh](../evidence/s03/current-refresh-0ffdc971/README.md). Check framing, truncation, retries, proxy trust, limits, cancellation, hook order and TLS, HTTP and QUIC behaviour over real sockets. Review the optional [TLS hybrid key-exchange policy](Technitium-Rust-TLS-PQ.md) separately. |
| S04 | open | Core policy, advanced blocking and forwarding, independent client groups, domain and regex lists | Import a synthetic configuration. Replay overlapping IPv4/IPv6 groups, listener precedence, allow/block and CNAME decisions. Vary listener port and address separately. Prepare the Q033 domain precedence fixtures. Retain the Q022–Q024 reviews for their recorded scopes. Resolve [Q047](Technitium-Rust-DNS-Checks.md#q047--feed-edits-during-refresh) for configuration changes during a download. Check per-feed recovery, rule attribution and before/after policy decisions. Review any difference from the proposed retention of the last valid rules. |
| S05 | open | Resolver, forwarding, DNSSEC validation, delegation, negative cache, stale serving and prefetch | Recheck the selected Hickory adapter in the integrated candidate. Compare signed and unsigned chains, concurrent views, expiry, cancellation, validation failures and EDE. Vary view and validation state independently. Prove which peer handled each view even with identical answers (Q010). Recheck admission, sharing and counter deltas under background load (Q025 and Q026). Qualify validation reuse, adaptive forwarding and ordinary denial corrections in the integrated build. Resolve Q027, Q033, Q043 and Q044, including [indexed forwarding](Technitium-Rust-Operational-Resilience.md#q033--forwarding-precedence-and-validation). Repeat Q009 and Q031 through the resolver. Verify memory and work limits, distinct deadlines and recovery after a stale answer. |
| S06 | open | Authoritative zone types, special zones, lookup, metadata and catalog basics | Compare wildcards, delegations and negative answers. Round-trip zone files and rerun recursion and view tests with real local authority (Q011). Repeat Q024, Q025 and Q033 with real local data and native forwarding zones. Resolve [Q048 and Q049](Technitium-Rust-Authority-Checks.md#authority-view-and-online-publication-extensions) for client- and destination-prefix selection, scoped removals and live approval. Reassess the merged resolver and authority path before accepting the integrated candidate. See the [prior scoped review](../evidence/s06/EXIT.md) and [historical integrated rerun](../evidence/s05/INTEGRATION-2026-12-18-6CF6A41.md). |
| S07 | planned | NOTIFY/UPDATE/AXFR/IXFR, secondary refresh, TSIG complex cases; [partial original UPDATE capture](../evidence/s07/UPDATE-PERMISSION.md) and [AXFR/IXFR baseline](../evidence/s07/ZONE-TRANSFER.md) | Test prerequisites, serials, peer authorisation and transfer interoperability. Confirm refused updates leave RRsets and serials unchanged. Recover interrupted transfers. Repeat Q021 with TSIG and IXFR. |
| S08 | planned | Metrics, query logs, stats, dashboard data, structured error diagnostics | Resolve Q028 and repeat Q023 for redaction. Verify provenance and per-client counters through cache hits and shared work. Bound telemetry cardinality, queue loss and history pages; exercise privacy before persistence, retention and pagination during concurrent arrivals. Follow the [Pi-hole-informed Q028 extensions](Technitium-Rust-DNS-Checks.md#q028--origin-of-blocked-answers). |
| S09 | planned | v15 management API, distinct UI, RBAC, tokens, TOTP, LDAP, OIDC and import/export | Reconcile the [method/path matrix](Technitium-Rust-API-Contracts.tsv) and fallback. Run the [eight API scenarios](Technitium-Rust-API-Checks.md#mandatory-scenarios) and resolve Q013–Q020. Test authentication and operation permissions independently. Compare responses and post-state, including denied writes. Test [record expiry across restart](#record-expiry-across-restart) (Q012), restore and API client interoperability. Resolve Q029 for listener rollback and repeat Q031 through settings changes. If enabled, verify the optional Q024 preview against the independent S04 comparison. Repeat Q022 with concurrent feed edits using `S04-LISTS-001`. Check candidate-only operator metadata and prohibited edits under Q029 while preserving v15 payloads. |
| S10 | planned | Authoritative signing, key lifecycle and denial proofs | Check signed-zone interoperability, rollover eligibility, retirement, recovery and migration of test keys. Resolve [Q040–Q041](Technitium-Rust-Authority-Checks.md#q040-independent-dnssec-checks) for trust and key recovery. Repeat Q035 for signed zones and Q039 for signing schedules. |
| S11 | planned | DHCPv4 scope/lease/options, dynamic DNS | Use an isolated segment. Import a test scope and reconcile leases and DNS after renewal, expiry and restart. Resolve Q032 for reservation ownership and A/PTR conflicts. |
| S12 | planned | Full first-party app parity, app config schemas, optional extension runtime | Verify hook order and configuration for each app. Repeat S09-API-008 with the actual test app. Report ABI gaps. Test quotas, timeouts and worker failure where applicable. |
| S13 | planned | Cluster primary-secondary, replication/catalog, cross-version promotion | Verify identity, certificates, repeated sync, staged configuration, failure and promotion. Resolve Q030 for selective replication and checkpoint recovery. Demonstrate mixed-version operation separately. Repeat Q034 catalogue ownership on the secondary. |
| S14 | planned | Linux/ARM64 packaging, Windows parity if in scope, migrations/rollback | Exercise the Linux test archive with [S14-PACKAGE-001](../packaging/linux/README.md). Repeat the [installed systemd lifecycle](../packaging/linux/README.md#installed-service-checks) on disposable x86-64 and ARM64 hosts. Test clean install, upgrade, restore and interrupted migration with least privilege. Replay S09-API-006 for selective restore. Repeat Q029 and Q030 under the installed service. Verify rollback and disclose platform gaps. Repeat Q041 with backups. Record the tested operating system and CPU support matrix for Q042. |
| S15 | planned | Release hardening, independent conformance, differential and performance reports | Reconcile all mandatory cases, unresolved questions and reviewed differences against the release build. Rebuild decision totals for each release configuration and review every open gap. Repeat the [load and recovery checks](Technitium-Rust-DNS-Checks.md#performance-and-release-replay). Reconcile the [operational resilience cases](Technitium-Rust-Operational-Resilience.md) and required integrated reruns. Verify upstream drift, resource limits, independent security review, SBOM, signed artefacts and rehearsed rollback. Repeat Q037 under sustained load. Resolve [Q042](Technitium-Rust-Authority-Checks.md#q042-socket-performance-and-optional-acceleration) on ordinary sockets. Record the case for adopting or deferring acceleration. |

The [transport counters](../evidence/s03/TRANSPORT-COUNTERS.md) add operational
observations and reopen source-bound coverage for the changed implementation.
The S03 release counts above remain historical at their recorded build.

### Slice acceptance record

Link the status cell to a reviewed, versioned record when accepting a slice. Use a short Markdown record or an equivalent machine-readable record with the following fields.

| Field | Required information |
|---|---|
| Identity and inputs | Slice, scope, tested commit, prerequisite evidence, target and feature set, reference and fixture digests |
| Reproduction | Toolchain, lockfile digest where applicable, commands, environment and links or hashes for the results |
| Verdicts | Each exit criterion, required assertions checked versus planned, unverified observations, question IDs and revisions, approved differences, conformance and decision coverage by build. |
| Review and handoff | Reviewer, date, decision, unresolved items with owners and retest triggers, next behaviour and any earlier record superseded |

Starting with S01, check the [decision scope](Technitium-Rust-Decision-Scope.tsv) and the actual Rust changes at each review. Record any unmeasured behaviour. A missing measurement tool leaves a coverage gap, while functional tests can proceed independently. Keep any affected mandatory exit criterion open. An accepted functional slice cannot confer a coverage result.

Keep the controlled S04 and S05 authority as a baseline. Repeat those scenarios through the native S06 authority on the same candidate before pilot approval.

A pilot requires S00–S06, the necessary telemetry and administration from S08/S09, and the relevant packaging and validation checks from S14/S15. Keep DHCP and cluster participation disabled until separately verified. A pilot covers only the declared features.

## 6. Behavioural verification

### S00 reference build and first capture

**Q001. Establish binary identity (`S00-BUILD-001`).** The [server project](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsServerCore.csproj#L27-L47) references five DLLs through the sibling `TechnitiumLibrary/bin` directory. The [network library](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/TechnitiumLibrary.Net.csproj#L43-L46) references the base and IO projects. Include [ByteTree](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.ByteTree/TechnitiumLibrary.ByteTree.csproj#L16-L18) and [Security.OTP](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Security.OTP/TechnitiumLibrary.Security.OTP.csproj#L7-L9) explicitly.

1. Build the [library](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/TechnitiumLibrary.Net.csproj) and [server](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsServerCore.csproj) through their original .NET 10 projects. Use clean sibling checkouts and build the library projects in Release for AnyCPU before the server. Resolve framework references and resources. Record both source revisions, SDK/runtime, build flags and package versions. Match the five output hashes to the files selected by the server build. Keep claims about the source build separate from any comparison with a published release.
2. Build a test-only command-line runner that calls the real [ZoneFile methods](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ZoneFile.cs#L137-L260). Feed it [24 synthetic input records](Technitium-Rust-TTL-Inputs.jsonl), one JSON object per line. Each `parse` input is a string for `ParseTtl`. Each `format` input is an unsigned 32-bit integer for `GetTtlString`. Keep the runner free of duplicate parsing logic. Record hashes for the assemblies actually loaded and list unused build references separately. Check the loaded `TechnitiumLibrary.Net.dll` against the build manifest. Change its expected digest in a disposable copy and require rejection before capture.
3. Capture each ID twice in fresh processes under a recorded culture and checked-arithmetic configuration. Store either the typed result or the exception category. Keep diagnostic text separate unless it forms part of the public contract. Compare seconds and formatted text exactly. Preserve the difference between trailing digits in `1h30` and the explicit minutes in `1h30m`. Record how arithmetic overflow behaves before deciding the Rust contract.
4. Compare the runs by ID. Verify the comparator catches a one-second change in a successful result, a missing ID, a duplicate ID and an error replaced with a value. Use disposable copies for these checks. Preserve the original output. Investigate disagreement before promoting any capture to an expected result.

**Q002–Q007. Check the inputs by behaviour.** Read the groups in the [question register](Technitium-Rust-Behaviour-Questions.tsv). In particular, `S02-TTL-013` tests a decimal beyond the unsigned 32-bit range. `S02-TTL-014` exercises addition of two individually valid terms. Record the library build’s overflow setting and both observed outcomes before selecting a Rust error or arithmetic policy. Keep the comparison controls in step 4 separate from the manifest control.

The seed file contains inputs only. For each output, retain its ID and exactly one typed value (`seconds` or `text`) or an `error` category. Record the mapping between reference exceptions and Rust errors in the comparison rules. A crash or timeout is a harness failure and cannot match a reference exception.

In S01, repeat the comparison checks with the Rust reader. In S02, exercise the actual Rust library against the frozen results. Add separate cases around unit boundaries and check `parse(format(t)) == t` over representative values. Record the seed for generated cases and retain reproducible failures. Keep an independent set of inputs out of the implementation examples and run it before accepting S02. The tests concern zone-file conversion. DNS wire TTL and cache expiry have their own contracts.

### Evidence for each slice

Maintain a small machine-readable case index alongside the fixtures as S00 progresses. Record one requirement per observable behaviour, with one or more case IDs. Reuse IDs across test reruns. Keep the following records separate so a Rust run cannot rewrite its expected answers.

| Record | Required information |
|---|---|
| Requirement | Stable ID, slice, pinned source path and symbol or API registration, applicable RFC section, scope decision and rationale |
| Case | Unique ID, requirement links, synthetic input, initial state, clock or seed, sequence of actions, expected output and relevant state changes |
| Reference | Source and build manifest, environment, case-set digest, fixture schema, comparison rules and SHA-256 digests of the expected results |
| Run | Candidate commit, lockfile digest, toolchain, target, features, reference digest, command, per-case outcome and first differing field |
| Intentional difference | Exact case and field, reference and intended outcomes, reason, review decision, regression test and conditions for re-evaluation |

For a new behaviour, capture the original first, implement a small Rust change, then replay the affected cases and the existing slice suite. Keep the expected data read-only during replay. Debug a mismatch with the smallest reproducible case. Run independent boundary, property and conformance tests before closure. Keep a regression case for each confirmed discrepancy. When the original conflicts with a correctness or safety requirement, test the intended behaviour and document the difference without requiring the Rust port to reproduce the defect. Preserve the original observation even if an RFC or the agreed product contract calls for different behaviour.

### Evidence for each assertion

Define the required assertions for a case before capture. For example, a refusal code and no recursive dispatch are separate claims. Attach the following fields to the existing reference or run record. Reuse its manifest and case IDs.

| Field | Rule |
|---|---|
| Identity | Run ID, case ID, step, assertion ID, observer and observation window. Check uniqueness and reconcile against the planned list. |
| Origin | Identify the reference process, candidate, independent peer, state reader or source location. Identify test doubles explicitly. |
| Basis | Mark a direct reading as `observed`. For `derived` values, link the input evidence and the deterministic rule. An `inferred` expectation guides a new test and cannot supply a passing result. |
| Completeness | Record `complete`, `partial` or `unknown`, the limits encountered, units checked and total where known. Preserve an unknown count separately from zero. |
| Result | Keep the typed observation, or a reference to it with a SHA-256 digest, alongside the comparison rule and verdict. Bind evidence IDs to immutable content. Retain the original when superseding a record. |

An assertion can pass only with complete evidence for its stated scope. Reading a source branch establishes how it is written. Only an attributed run can establish that a specific request took it. A derived result inherits any relevant gaps in its inputs. Keep a confirmed mismatch visible even if other checks are incomplete. List unverified assertions alongside failures. An exact case match requires every mandatory assertion to match. A reviewed difference applies to its named field only. If the planned assertion set is missing or empty, report the gap and withhold acceptance.

**Q008 and Q009. Test the observer.** For [recursion refusal](Technitium-Rust-Decision-Coverage.md#first-dns-exercise), start the observer before dispatch, correlate the request and wait for tracked work to finish within a declared deadline. Check that the permitted case produces a counted call. Exercise the following three inputs offline in S01, then repeat against the S03 dispatcher.

| S01 case | Evidence alongside a matching REFUSED reply | Verdict for zero recursive calls |
|---|---|---|
| `S01-EVIDENCE-001` | Healthy observer, complete request window, zero calls | Match |
| `S01-EVIDENCE-002` | Observer stopped before work finished, zero calls recorded so far | Unverified |
| `S01-EVIDENCE-003` | No observer record | Unverified |

Q008 passes when the harness accepts 001 and correctly withholds the zero-call verdict for 002 and 003. These synthetic controls earn no application or MC/DC credit. Q009 closes on the controlled S03 dispatcher. Link separate reruns through the S05 upstream and the S06 authority before the pilot.

A correlated call disproves the zero-call assertion even if a later event is lost. An empty upstream log alone cannot settle whether the server entered its resolver. Use the dispatch observer for that claim.

### Open behaviour questions

Use [the register](Technitium-Rust-Behaviour-Questions.tsv) for open and resolved questions, including contradictory observations. Each `gate` is the first slice whose acceptance requires an answer. The TTL IDs retain their S02 names because S00 captured their reference results. A case ID identifies a test across runs. Its review record establishes the observed scope. A dash means no evidence or review has been recorded in that field.

1. Record a precise question, a distinguishing probe, case IDs and a closure test. Use one stable ID. A later question does not hold up an earlier slice unless it invalidates a prerequisite.
2. Keep the question `open` while evidence is missing. Mark conflicting observations `disputed`. Retain both sets of IDs and investigate the difference in inputs, build or observation method. A later successful run cannot erase a conflict. Summaries must report omitted rows and link the full list.
3. Mark it `resolved` only with supporting evidence and a review reference giving the answer, reviewer, date, limits and disposition of conflicts. Check the row revision before updating and increment it on each change. If a relevant input changes, reopen the question and any affected acceptance decision. Retain the prior review in history.

A resolved reference question establishes what was observed on that build. Rust parity still requires candidate replay. A gate remains open while any question required by that gate lacks a current reviewed answer.

### Compare what the client observes

| Boundary | Test design and comparison |
|---|---|
| S02 codecs and migration | Round-trip Technitium ANAME 65280, FWD 65281, APP 65282 and opaque unknown records. Check numeric type and payload bytes. Verify routing metadata stays internal on ordinary client paths. Compare imported field values, rejected versions and unchanged source files. |
| S03 and S05 DNS | Use controlled authorities and transport peers. Compare response or deliberate drop, RCODE, flags, owner, class, type, RRsets, TTL, EDE, validation and upstream selection. Verify request/response ID correlation before normalising IDs. Preserve record order where meaningful. Use exact bytes for wire contracts and verify signatures against the original message bytes. |
| S04 and S05 policy and cache | Query the same name and type concurrently from two groups with different upstream answers and no public ECS. Repeat warm, reverse the order and change one route. Check each answer, upstream calls and cache view. Cancel one of two same-view waiters and verify the other completes. Advance time across expiry and the configured stale deadline. |
| S06–S08 and S10–S14 state | Start from identical isolated snapshots. Replay a sequence, then compare externally visible state after each action and after restart. Include rejected updates, zone serials, transfer recovery, log counters, signing transitions, leases and A/PTR records, app hook order, cluster generations and restore results as applicable. |
| S09 HTTP | Use synthetic identities and separate disposable instances. Compare status, relevant headers, typed JSON or download bytes, permissions and resulting state. Test allowed, denied and invalid requests. Reset state between independent cases. |

The API inventory lists 142 GET/POST registrations and three POST-only registrations, giving **287 method/path pairs plus one fallback**. Assign each a scoped test or an explicit disposition. Classify requests by side effect. For example, [adding a record accepts both GET and POST](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/DnsWebService.cs#L2148-L2149). On fresh instances, try each method with permitted and denied roles, then use a separate read-authorised identity to inspect the zone via `/api/zones/records/get`. A denied operation must leave the zone unchanged. Never mirror writes into live systems.

For the 82 RFC and draft inventory entries, record applicability, supersession and testable sections. Track conformance separately from matching the reference. Registration counts and source-file counts measure inventory size only.

### Management API compatibility

Treat each [matrix row](Technitium-Rust-API-Contracts.tsv) as a separate S09 obligation. The registration establishes method and path, the pinned guide describes intended use, and the optional client supplies real request shapes. Resolve disagreement with paired observations of the reference. Keep unsupported routes and deliberate differences visible in the acceptance record. A matching client path alone establishes no behaviour.

In `tdns-admin`, decode query, form, multipart and JSON inputs into endpoint-specific request types. Preserve field presence through validation. Apply a default once, only when its input is absent and the operation, record type and current configuration are known. Check authorisation before dispatching a typed command. Encode explicit result types for status envelopes, typed payloads and download streams. Keep wire names and compatibility aliases at the HTTP boundary.

Use a separate HTTP driver in `tdns-testkit` with its own inputs and response checks. Replay against the .NET reference and Rust candidate independently. Apply [the scenario and drift rules](Technitium-Rust-API-Checks.md) before S09 acceptance and at the S15 release review. Where later slices supply a real backend, record the interim scope and require a fresh run against that backend.

### Checks across DNS components

The [DNS policy and resolver cases](Technitium-Rust-DNS-Checks.md) cover Q021–Q028 and Q043, the minimized NS regression and ECS validation controls under Q044, wildcard UDP under Q045 and feed configuration changes under Q047. Look up `S05-ECS-001` under Q043 for scope selection and Q044 for the AD and proof checks. Keep the original Q009–Q011 obligations. The S04 configuration comparison is a test harness operation. Any operator-facing preview is optional, isolated from live state and outside the 287 v15 cases.

**Q010. Separate routing from answer equality.** Give two isolated policy views different controlled peers. Use the same name and type, no public ECS, cold caches and overlapping requests. For `S05-VIEW-001` both peers return the same unsigned answer. Join each incoming request to the selected peer using a test trace and an independent count at that peer. Hold the first peer response until both requests enter lookup. Require trace evidence of overlapping misses and bound the wait. Mark the concurrency check unverified if the harness ran the requests serially. Two calls in aggregate cannot establish correct routing. Inspect the cache partition and peer counts on warm repeats. For `S05-VIEW-002` give the peers different answers and reverse arrival order. Repeat both orders from reset state. On a disposable result, swap the peer labels without changing the responses. Require a route mismatch. Equal RRsets alone cannot establish view isolation.

**Q011. Replace the test double.** Repeat the permitted recursion case against the S06 authority. In `S06-LOCAL-001` establish a miss with no applicable local zone. In `S06-LOCAL-002` add a complete local A answer for that name. Reset caches between runs. Check AA, RCODE and the answer alongside separate dispatch and peer counts. Keep the S03 stub and S05 peer results, but only the integrated run settles the authority question.

### Operational resilience

Run the [12 registered resilience cases](Technitium-Rust-Operational-Resilience.md) for Q029–Q033, including [DoQ reuse across views](../evidence/s05/DOQ-REUSE-AND-CACHE-PRESSURE.md#s05-forward-005) (`S05-FORWARD-005`). Track the supplemental `S05-SOURCE-ADMISSION` check under Q031 and the optional `S05-FORWARD-004` padding trial under Q033 separately. The first gate checks its own component. Preserve each later integration result separately under the same case ID with the backend, build and run identified. The new cases exercise existing behaviours and leave the API inventory unchanged.

| Question | First gate | Integration evidence |
|---|---|---|
| Q029 | S09 | S14 installed service, listener rollback and cold start |
| Q030 | S13 | S14 interrupted replication, saved checkpoint and retry |
| Q031 | S03 | S05 resolver and S09 settings API, observed source per connection |
| Q032 | S11 | Authoritative forward and reverse reads alongside lease state across restart |
| Q033 | S05 | S04 prepares policy inputs. S06 repeats with local authority and native forwarding |

### Record expiry across restart

**Q012. Distinguish the wire TTL from deletion of an authoritative record.** The server reads [two TTL fields](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/WebServiceZonesApi.cs#L3839-L3842), records [modification time and expiry](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/WebServiceZonesApi.cs#L4216-L4220) and [persists both](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ResourceRecords/GenericRecordInfo.cs#L64-L116). Inspect [timer setup on load](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs#L295-L362) and [deletion and save](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/ApexZone.cs#L557-L604). These code paths motivate the test. The actual timing and outcomes still need reference captures.

1. For each case restore a fresh, isolated primary `ttl.test` with no wildcard. Use POST `/api/zones/records/add` to add `age.ttl.test`, type A, address `192.0.2.10` and `ttl=10s`. Set `expiryTtl=1m` for `S09-ZONE-EXPIRY-001` and `expiryTtl=0` for `S09-ZONE-EXPIRY-002`. Keep other inputs fixed.
2. Use an independent reader at `/api/zones/records/get` and send uncached, non-recursive queries directly to the authority. Record the write response, persisted modification time, record presence, expiry metadata, RCODE, AA, RRset and wire TTL as separate assertions. Use the initial [`lastModified` field](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/WebServiceZonesApi.cs#L845-L848) as the time origin throughout, even if a later read differs.
3. For the proposed schedule, check at 15 seconds, restart at 20 seconds, check again at 50 and 65 seconds, then restart again and recheck. The 15-second read tests survival past the wire TTL. The 65-second read is intended to distinguish the original 60-second deadline from a new minute starting at restart. Keep the post-expiry observation before that second possible deadline.
4. Measure clock skew, restart duration and timer variation on both references. Set the observation window from repeatable evidence before replay. If timing cannot distinguish the two paths, widen the separation between events and recapture. Do not claim a precise deletion instant from polling. Check the zero-expiry control throughout.
5. Reject a disposable replay in which the write response matches but the expired record reappears after the second restart. Preserve any reference discrepancy and review the intended behaviour separately.

If S09 exposes an expiry countdown, derive it from the persisted deadline and
verify it against the restart and deletion observations in
`S09-ZONE-EXPIRY-001/002`.

### Resolving a discrepancy

First distinguish a product mismatch from an incomplete observation, a broken harness or a changed reference. Repair the failing check before changing product code when the observer is at fault. If repeating a run gives the same gap without new information, record the missing evidence and change the probe.

For a reproducible Rust defect, freeze the input, pre-state, clock, expectations and comparator. Demonstrate that the regression test fails on the affected revision **at the disputed assertion**, then passes on the corrected revision. Link both run IDs, the change and a fresh slice replay. A compilation failure or unavailable old build leaves reproduction unverified. Report that limit explicitly. Never regenerate expected results to make the correction pass.

### Acceptance and upstream changes

- **Reproducibility.** Use two isolated reference nodes for server scenarios. Control clocks, seeds and upstream responses where possible. If a field varies, document its comparison rule, reason and bound per case. Check that a difference outside the bound fails. Never discard an entire response section to hide variation.
- **CI.** Once S01 exists, run `cargo +1.99.1 build --workspace --locked` and `cargo +1.99.1 test --workspace --locked`, including offline replay of the reviewed fixtures. Test the supported feature combinations. Keep reference capture in a separate job with explicit inputs. Verify no reference executable or service is required by the release build.
- **Completeness.** Reconcile the required case IDs with the run. Fail on missing, duplicate, unexpected, skipped, stale or unstable mandatory cases, unexplained differences, or a harness error. Report exact matches and reviewed deviations separately. A deviation applies only to its listed field and intended value. An unexpected return to the reference behaviour also requires review.
- **Drift.** A change to the reference build, input, state setup or comparison rule invalidates the affected evidence. Re-run the old and proposed references on shared inputs. Review that diff separately from the Rust comparison, version the replacement fixtures and replay the candidate. Keep removed cases and the reason for retirement in the review history. A candidate-only change requires fresh replay against the same baseline. On resumption verify the input, build, observer and comparator digests before reusing evidence. A failed, interrupted or incomplete check requires a fresh run. The two mandatory reference captures must always execute independently. Preserve prior attempts and identify any assertions still unobserved.
- **Handoff.** At each slice boundary record the tested commit, commands, results, open differences, evidence links and next unverified behaviour. Keep raw captures and local configuration outside version control. Publish only reviewed synthetic inputs, expected results and redacted reports.

## 7. Independent quality and release checks

**Decision coverage.** Target 100% modified condition/decision coverage (MC/DC) for critical project-owned decisions in each release configuration. Apply the [decision coverage plan](Technitium-Rust-Decision-Coverage.md) to recursion, policy, view isolation, DNSSEC status, update and transfer authorisation, migration, authentication and privileged writes. Trace each requirement through actual Rust condition occurrences to passing cases and their observed paths. Keep skipped operands distinct from missing data. Record unsupported sites and reviewed gaps without credit. Report **unmeasured** while the inventory is incomplete.

**Release review.** Reproduce the coverage report from the retained evidence. Verify that every gap has a disposition and that no required functional test is outstanding. If the coverage target is missed, retain the shortfall and require an explicit, scoped risk decision before accepting S15. A waiver cannot change a measured result or authorise deployment.

**Conformance.** Run applicable standards tests and independently selected Hickory fixtures after licence review. Add property tests and bounded fuzzing for DNS and private records, EDNS/TSIG, policy lists, legacy formats, archives, API input and DHCP options.

**Quality and security.** Forbid unsafe Rust in project code by default. Document any narrowly reviewed platform exception and assess transitive dependencies separately. Reject panics on untrusted input. Review the lockfile, advisories, secret handling, privileges, TLS trust, extension capabilities, authorisation, cache integrity and resource limits. Require independent security review before external exposure.

**Performance.** Benchmark the reference and the Rust candidate as separate processes on the same dedicated host with identical CPU allocation, zones, blocklists, upstreams, transport, cache state and DNSSEC settings. Use controlled upstreams and synthetic/sanitized workloads. Measure cold/warm hit/miss, forwarding and iterative, policy groups, recursive timeout/overload, mixed UDP/TCP/DoH, memory RSS/peak, CPU, throughput and p50/p95/p99 latency, cache hit rate and loss/error rate. Record confidence intervals/repeats, durations, network variance and software versions. Do not promise percentage improvements before measuring. Require non-regression for agreed target loads and bounded operations under adverse inputs, then set optimization targets from results.

Follow the [performance and release replay](Technitium-Rust-DNS-Checks.md#performance-and-release-replay) for overload and recovery. Report allocation counts and bytes per query alongside queue peaks, tail latency, loss and recovery time. Separate instrumented allocation runs from latency measurements.

**Operational deployment.** Keep both production resolvers unchanged. Use an isolated test VM or container with a distinct address, ports and synthetic configuration. Start with synthetic traffic and then opt-in clients. Only compare authorised, sanitised read-only traffic. Do not duplicate updates, serve LAN DHCP or join the production cluster. Rehearse rollback and verify backup DNS before any separately authorised staged rollout.

## 8. Reproducibility and residual uncertainty

The [original audit](Technitium-Rust-Source-Audit.md) verified all 576 Technitium paths and 537 of 539 Hickory paths at the audited commits. Two Hickory binary fixtures remain excluded. The Hickory ledger covers the development snapshot. The [resolver trial](../evidence/s05/RESOLVER-SPIKE.md) identifies the release and features tested separately.

The [S00 review](../evidence/s00/review-2026-12-15/ACCEPTANCE.md) freezes the paired source build and 24 TTL outcomes. [S02](../evidence/s02/ACCEPTANCE.md) records Rust replay. Reuse those fixtures under the [drift rules](#acceptance-and-upstream-changes). The [S05 review](../evidence/s05/EXIT.md) accounts for refresh requests, signed expiry and upstream differences. Keep functional acceptance separate from release coverage, conformance, performance and deployment approval.

