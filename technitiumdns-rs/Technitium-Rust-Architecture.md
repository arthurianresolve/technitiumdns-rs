# Rust-native Technitium DNS architecture and implementation plan

**Revision 0.41** · 29 December 2026 · [Implementation snapshot `962488e0`](https://github.com/arthurianresolve/technitiumdns-rs/tree/962488e022eb32fddeefd7e05c2ee1eef2fcf919) · [Slice gates](#5-implementation-slices-and-release-gates) · [Resolver verification](#s05-verification-and-s06-handoff)

**S01 and S03–S06 remain open.** The [S03 acceptance](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/EXIT.md) covers the original transport scope. The scoped Q045 [link-local UDP reply-source deviation](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/Q045-REVIEW-HANDOFF.md) has an independent disposition; Q045 remains open for measured structural coverage and slice acceptance. The [S05 handoff](#s05-verification-and-s06-handoff) records the completed replays and remaining integration checks. Repeat the [S06 integration checks](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s06/EXIT.md#reproduction-and-handoff) before advancing to S07. The new S01 resource and S04 feed-generation extensions require the review recorded in the [material-improvement tracker](Technitium-Material-Improvements.md). Q040 tracks independent signed-denial review in S10.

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

The [workspace manifest](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/Cargo.toml) lists twelve project crates.
The daemon is `tdnsd`. Its first-party libraries are `tdns-authority`,
`tdns-cache`, `tdns-config`, `tdns-dnscrypt`, `tdns-engine`, `tdns-legacy`,
`tdns-policy`, `tdns-resolver`, `tdns-transport` and `tdns-wire`.
`tdns-testkit` supports development. The vendored `hickory-proto` is also a
workspace member. The patched `hickory-net` and `hickory-resolver` are excluded
from workspace membership.

The table describes intended ownership. The remaining crate names are proposals,
and some of their responsibilities already live in the crates above.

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

The [MTL verifier candidate](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md) extends
Q044 with independent VeriSign vectors, OpenSSL/PyCryptodome DNS wire fixtures,
response-wide ladder resolution and per-validator bounded ladder caches.
The [live MTL fork trials](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#live-verisign-fork-comparison) passed for signed A, altered A and authenticated denial. The [renderer at `72ac421`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#response-local-ladder-deduplication) deduplicates ladders and passes a downstream validator check. The [five-phase ZSK replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#live-zsk-rollover) covers a fixed KSK and DS. The [KSK replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md#live-ksk-rollover) covers a changing parent DS and a resolver restart during overlap. Independent review remains open.
[Current algorithm and policy results](Technitium-Rust-PQ-DNSSEC.md#current-status)

Subsequent PQ work includes
independent require-PQ policy review in S05, negotiated-group telemetry in S08,
certificate rotation in S09/S14, signing and rollover in S10, and measured
cross-product interoperability and resource budgets in S15.

The opt-in advertised-PQ policy connects view configuration to forwarding and recursor validation. Two [55-scenario daemon runs](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-policy-68700e9.json) at `68700e9` cover default, conditional, iterative, DoT and conditional DoT routes, cold and warm views, CD, hybrid TLS and capped ECS. The adapter checks distinguish isolated named anchors from cases with a trusted enclosing parent. Mixed-zone transitions, rollover and independent review remain open. [Policy and named-anchor evidence](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-POLICY-CANDIDATE.md#isolated-named-trust-anchors)

### Resolver component decision

The [current backend decision](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-BACKEND-DECISION.md) defines two production entry paths. `--resolver-config` uses `tdns-resolver::native::Service`: project-owned view selection, worker admission, deadlines, response cache, diagnostics and client replies around route-local Hickory 0.26.4 `Recursor` for explicit roots and `Resolver` for configured upstreams. A project-owned UDP connection under `Resolver` performs source and transaction checks and retries correlated incomplete TC replies over TCP; the [paired replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-TCP-FALLBACK.md) records why this adapter is necessary. Their final response caches are disabled; the recursor still has bounded name-server and validation caches. Legacy `--upstream-udp` and `--forwarding-config` use the separate project-owned explicit-peer forwarder and scoped cache. The daemon rejects mixing the native and legacy resolver configurations. The explicit-peer path has opt-in `--forwarder-doh-reuse` for bounded HTTP/2 reuse, partitioned by policy view, route generation, TLS identity, source and endpoint; see the [candidate profile](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/DOH-CONNECTION-PROFILE.md). The opt-in `--tls-require-hybrid` policy now covers native DoT/DoH defaults, conditional and named routes and DoT/DoH ECS variants; [candidate evidence](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/NATIVE-TLS-HYBRID-CANDIDATE.md) records negotiated-group, certificate and fallback controls. Independent extension review and release qualification remain open. The [client comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-CLIENTS.md) and mock remain controls. Rerun the paired workloads when either adapter changes; a custom iterative engine or deep fork requires its own reviewed decision.

Explicit peers use FIFO eviction by default. `--forwarder-cache-sieve` gives fresh hits a second chance under the same entry and byte limits. Each admission [clears at most 256 visit marks](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/sieve-pressure-7d5d2f89/README.md) across all required evictions. With `--forwarding-config`, `--forwarder-question-backoff` tracks a peer’s failures for the same question and resolver namespace. Its retry window doubles from one second up to 30 seconds. The `--forwarder-health` option tracks endpoint health independently. Eligible unsigned A queries to multiple targets share work across changes in question case and ID. Distinct [opaque EDNS options](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-MULTI-TARGET-SHARING.md#distinct-opaque-edns-options) keep requests separate. Each caller receives its own spelling and ID. [Forwarding trials and limits](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/ETCHDNS-FORWARDING.md)

**Adaptive explicit forwarding.** With `--forwarding-config`, use [`--forwarder-adaptive-health JSON_PATH`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-c-forwarding-controls) in place of `--forwarder-health` to schedule multiple targets by observed latency and failures. The [profile](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-resolver/src/health/adaptive.rs) accepts at most 4 KiB of JSON and tracks up to 1,024 endpoint histories. It starts with a 50 ms delay for alternatives and bounds the adjusted delay to 5–250 ms by default. After three failures the default retry delay starts at one second and doubles up to 30 seconds. Recovery uses incoming work, with one active probe per impaired endpoint and two overall by default. No timer sends queries. Native routes still select one upstream per route. The [adaptive scheduler](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-resolver/src/health/adaptive.rs) drops expired failure history even when the retry deadline lies further ahead. For [per-question backoff](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/ETCHDNS-FORWARDING.md#s05-failure-001-and-s05-forward-002), a DoH/2 timeout counts only after the POST flushes through TLS. DoQ requires acknowledgement of the finished request stream.

**Encrypted listeners.** DoT, HTTP/2 DoH, DoQ, HTTP/3 DoH and optional DNSCrypt share [three admission limits](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/CLIENT-FAIRNESS.md). The defaults allow 128 connections, 128 requests and 128 resolver waiters overall, with 16, 16 and 8 per client respectively. Listener and resolver limits still apply. The peer address identifies the client. Dedicated trusted-PROXY and plaintext listeners retain their existing paths.

On Linux, [`SIGUSR1`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdnsd/src/main.rs#L1017-L1028) writes [transport counters](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/TRANSPORT-COUNTERS.md) to standard error. With `--resolver-config` the daemon adds `resolver_counters version=1 mode=native` and [16 saturating counters](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-resolver/src/counters.rs) for native resolution. `SIGUSR2` writes client-admission counts and also requests a bundle reload when a DNSCrypt listener is configured.

**Resource reporting (Q046).** Opt in with `--resource-report` to emit budget and ownership records on `SIGUSR1` and at shutdown. The daemon budget is version 3, native resolver budget version 4, explicit-forwarder budget version 3, unmeasured resources version 2, process descriptor sample version 1, and client admission version 1. Linux process descriptor samples report best-effort process-wide FD/socket totals, include the sampler's `/proc/self/fd` directory FD in `open_fds`, and do not attribute resolver ownership or imply a configured budget; failed and unsupported samples are unavailable, not zero. The [paired Q046 comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/material-improvements/candidate-resource-comparison.json) maps 13 fields across configured UDP and DoT routes on both resolver paths and deadline rejoin at `6aea7979`. It rejected 27 candidate and 14 original controls. The [ownership follow-up](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/material-improvements/q046-ownership-follow-up.md) covers cancellation, waiter expiry, retained flights, cache reuse, idle TLS ownership and shutdown. Independent review, unmeasured Hickory/default-pool owners, decision coverage and S01 acceptance remain open. Shutdown allows up to 100 ms for monitored work to settle. A missing sample is not zero use, and quiescence does not establish process-wide socket cleanup.

**Upstream connections.** [Per-upstream settings](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/POOL-LIFECYCLE.md) bound connections, idle retention, idle timeout and age for explicit DoT, DoH and DoQ. For native TLS and HTTPS routes, [`connection_pool`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/POOL-LIFECYCLE.md#native-route-configuration) opts into exclusive DoT and HTTP/2 leases. Omitting it keeps Hickory multiplexing. Configured native pools share a limit of 256 connections. Test concurrent workloads before enabling exclusive leases.

**Explicit DoQ forwarding.** With `--forwarding-config`, opt-in `--forwarder-doq-reuse` multiplexes exchanges over authenticated connections keyed by view, generation, endpoint, source and TLS identity. [Connection lifecycle settings](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/POOL-LIFECYCLE.md) bound connections, idle retention and absolute age. Retiring a session preserves admitted sibling exchanges. A closing endpoint retains capacity through Quinn draining. The registry holds at most 256 keys and defaults to 16 retained idle connections. The [view replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/doq-views-admission-refresh/README.md) and [earlier release observations](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/DOQ-CACHE-RELEASE.md) apply to their recorded builds.

The [historical native ECS boundary diagnostic](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/NATIVE-ECS-BOUNDARY.md) measured an ECS-disabled route reusing a global answer across two client ECS prefixes. Native UDP, TCP, DoT and DoH/2 forwarders support opt-in scoped ECS and source privacy rules. [DoT and DoH/2 comparisons](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-DOT-ECS-CANDIDATE.md) cover capped outbound ECS, cold client echo and covered warm reuse. Rust preserves the cold client's /32 where the original returns /24. Native DNSCrypt and iterative ECS remain rejected. The explicit-peer scoped cache remains a distinct path. The [paired original iterative capture](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/resolver-iterative-unsolicited-ecs-reference.json) accepted an unsolicited ECS leaf and served it warm across clients with validation off and on; the Rust iterative replay rejected it before global-cache admission. Keep the remaining view, validation and transport matrix open under Q043 and preserve bounded cache work and the existing transport contracts.

Without an enabled resolver path, recursion stays disabled. The native [default limits](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-resolver/src/config.rs) allow 64 workers, no queue, 512 waiters and 4,096 cache entries with a 16 MiB cache budget. Caller and worker deadlines default to 2.5 and 4 seconds respectively. Stale service and prefetch require explicit configuration.

**Native background work.** In [`limits`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-resolver/src/config.rs), `foreground_reserved` defaults to zero. Prefetch and stale refresh share at most `workers - foreground_reserved` active workers. Each class also has a cap, `prefetch_workers` or `refresh_workers`. Omission allows up to `workers` and zero disables new work for that class. None of the three settings may exceed `workers`. Background work must acquire capacity immediately. Only foreground work can queue. Eligible callers can still join work for the same key within waiter limits. A caller leaving does not cancel the worker or revoke its right to publish within its deadline. The [one-worker comparison and three-worker replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/background-87ce2fb2/README.md) verified queue ownership, progress and publication under controlled load.

**Native stale replies.** Set `limits.stale_reply_ttl` to 0–86,400 seconds to control the advertised TTL independently of `stale_secs`, `stale_wait_ms` and `stale_retry_secs`. If omitted, the [pool](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-resolver/src/pool.rs) uses the remaining retry interval rounded up to seconds, or 30 seconds outside backoff. The [renderer](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-resolver/src/reply.rs#L532-L557) caps secure stale replies at the remaining signature lifetime and rejects expired cached signatures.

A downstream cache can keep the old address after a successful refresh.
In the [two-cache replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-STALE-REFERRAL.md#downstream-cache-after-recovery),
TTL 30 still allowed an old answer at 29 seconds on both servers.
Use zero for revalidation on the next downstream query or a short value
within the acceptable recovery delay. The upstream retry timer is separate.

**Native validation reuse.** In [`limits`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-resolver/src/config.rs), `validation_reuse_entries` defaults to zero. Set it to 1–256 to reuse authenticated positive DS and DNSKEY answers in [validating forwarding and iterative routes](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-resolver/src/backend.rs). Each route has a separate `validation_reuse_bytes` budget of 1 KiB–4 MiB, default 256 KiB. ECS variants of one route share the budget. The [cache](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/vendor/hickory-net/src/dnssec/authenticated_cache.rs) requires the same trust anchors and policy and isolates views, routes and configuration generations. Unchecked lookups and live authority child bindings bypass it. New data and signature TTLs, remaining proof lifetime and signature validity all constrain reuse. The cache excludes denials, aliases and failures.

**Cached wire TTLs.** The [shared calculation](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-wire/src/ttl.rs) rounds each record's remaining lifetime to the nearest second, breaking exact ties toward the even integer. Apply the SOA minimum and signature limits where required. Keep expiry checks at the original deadline. A live answer can advertise zero during its final half second. The [Q046 comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/material-improvements/q046-ownership-follow-up.md#cached-reply-ttls) requires the full warm response, including TTL 59, after a 500 ms quiet window and a sample.

**Native cache pressure.** With `--resolver-config`, [`make_room`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/crates/tdns-resolver/src/pool.rs) enforces both entry and byte limits. When retention deadlines are out of order, it examines up to 16 positions from the FIFO head per admission. Entries past their TTL and permitted stale window go first. Any further eviction follows FIFO order. Ordered deadlines skip the scan. This policy runs automatically and is separate from the explicit-peer SIEVE option. [Admission and FIFO fallback](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/DOQ-REUSE-AND-CACHE-PRESSURE.md#s05-cache-maintenance-001)

### S05 verification and S06 handoff

**S05 and S06 remain open.** The forwarding, authority and cache results
at `1029825c` predate the [UDP admission correction](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s15/UDP-ADMISSION-RECHECK.md)
at `e3326582`. Use the [requalification checkpoint](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay)
to identify which comparisons to repeat. The [route replay at `0ffdc971`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/ROUTE-REPLAY-0FFDC971.md)
covers twelve earlier ECS schedules.

Q042 separates [regression, dedicated
reference and deployment checks](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/tools/perf/Q042.md). The [full-daemon
trials](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s15/q042-7212323b/README.md) retain ordinary sockets.
Deployment hardware, independent traffic measurements and service limits
remain open. Recheck [campaign freshness](Technitium-Material-Improvements.md#campaign-freshness)
when inputs change.

**Forwarding and authority.** The [integrated forwarding replay at `1618ca97`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/integrated-forwarder-1618ca97/README.md)
passed 62 release tests on the same runtime as the [signed comparisons](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/signed-original-1618ca97/README.md).
The integrated schedules checked 94 authority controls and 512 signed ECS replies.
The separate [live authority replay at `2cb17e64`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s06/authority-handoff/README.md)
verified 212 processes, 192 routes, 960 referral replies and four lifecycle trials.
The [retry replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/waiter-retry-deadlines-6952ac57/README.md)
matched 56 reply hashes and retained 18 upstream DO differences. Review
[compatibility decisions](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/COMPATIBILITY-ADJUDICATION.md) separately.

The [Q027 source check](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/PLAN-HISTORY.md#q027-source-check)
rejected the `a60e9b9` stale-referral pair after the resolver changed.
[Two new captures](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-STALE-REFERRAL.md#repeated-native-udp-observations)
at `5cc9549` and `83c70a1` passed the source check and agreed on the
client replies, peer queries, retained cache entry and both recovery orders.
The original returned empty NOERROR where Rust served a stale A.
Independent review of this difference remains open.

**Q044 validation.** At `0ffdc971`, the [daemon algorithm and policy suites](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/DNSSEC-REPLAY-0FFDC971.md)
passed twice. The [algorithm guide](Technitium-Rust-PQ-DNSSEC.md#current-status)
distinguishes candidate support for algorithms 18 and 19 from the unsupported
controls for 16 and 17. The peer trials include ZSK and KSK transitions.
Matched Technitium comparisons and independent review remain open. The [minimized NS regression](Technitium-Rust-DNS-Checks.md#s05-minimized-ns-negative-results)
and signed ECS controls have separate observations.

**Q027 recovery.** The [changed-CNAME correction](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/material-improvements/README.md#ecs-stale-refresh-at-79e55d3b) passed four concurrent trials at the original 200 ms stale wait. The [cache-state replay at `7212323b`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/cache-state-7212323b/report.json) covered 13 schedules in 52 trials. After an incomplete referral, Rust retained the stale A answer where Technitium cached empty NOERROR. [Fresh replacement](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/resolver-stale-referral-recovery-5cc9549.json) cleared retry in both deadline orders. The [configured TTL comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/stale-ttl-d465cf5e/README.md) found 36 differences in 108 client replies at settings of 0 and 7 seconds. Review downstream retention and the [unrelated SOA case](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/retry-and-soa/README.md) separately.

**Remaining integration work.** Exercise shared work, cancellation, publication, cache charging and retirement with [resource reporting](Technitium-Material-Improvements.md#resource-reports) disabled and enabled. Repeat Q048 and Q049 with live authority before S05/S06 review. Review the [replayed DNSCrypt profiles](Technitium-Rust-DNSCrypt.md#local-branch-integration) against the compiled condition occurrences before accepting any pairs.

**Optional resolver controls.** [Authenticated validation reuse](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-b-reuse) and [adaptive forwarding](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/OPERATIONAL-IMPROVEMENTS.md#implemented-s05-c-forwarding-controls) are opt-in. Repeat the signed, ECS and forwarding comparisons with each option off and on. The [paired DS replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/denial-corpus-647fc959/README.md) covers zero and shorter received data and signature TTLs with reuse off and on. The [pinned DS and DNSKEY controls](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/signed-original-90402015/README.md#ttl-and-signature-boundaries) measured ordinary client caching. Match eviction and reuse budgets before comparing validation-cache behavior.

**Ordinary DNSSEC denials.** The [three signed schedules](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/COMPATIBILITY-ADJUDICATION.md#ordinary-dnssec-denial-validation) exercised 71 of 97 Q040 corpus IDs. At [exact signature expiration](Technitium-Rust-Authority-Checks.md#q040-independent-dnssec-checks), fresh denials authenticated with TTL zero. The [Rust outage replay](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/stale-ttl-d465cf5e/README.md#exact-signature-expiry) withheld cached denials and stale addresses at equality. The [pinned comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/signed-original-90402015/README.md#ttl-and-signature-boundaries) found that Technitium returned the fresh denial twice at TTL 60 with one leaf exchange. The [complementary handoff](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/denial-handoff/README.md) exercises the other 26 questions without new accepted-ID credit. The [iteration sweep](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/denial-handoff/README.md) distinguishes response hits from failure backoff across seven NSEC3 iteration counts. The [replay at `1618ca97`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/signed-original-1618ca97/README.md) repeated the handoff and sweep on the `a286832d` build. Its separate [insecure-child control](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/insecure-child-control/README.md) verified complete iterative unsigned-child lookup, parent-side DS provenance and checked/CD isolation. Bare-referral disposition, remaining variations and [independent review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RFC8198-REVIEW.md) remain open. RFC 8198 synthesis remains disabled.

[Earlier resolver comparisons](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/PLAN-HISTORY.md#resolver-and-authority-comparisons)
retain the schedules, timing overruns, peer observations and build-specific limits.

| Question | Status | Evidence | Required follow-up |
| --- | --- | --- | --- |
| Q010 | resolved | [Concurrent view isolation](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-VIEWS.md#dispatcher-review) | Repeat with native authority and verify each selected peer even when answers match. |
| Q025 | resolved | [Admission, queuing and memory](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/EXIT.md#q025-admission) and [encrypted-client limits](Technitium-Rust-DNS-Checks.md#q025--admission-under-load) | [S06 native admission](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s06/EXIT.md#q025-admission) covers local answers and publication. Repeat with foreground reservation and independent background limits. Size production workloads in S15. |
| Q026 | resolved | [Caller deadlines and retained work](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/EXIT.md#q026-shared-work), the [paired UDP/TCP deadline refresh at `7212323b`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/waiter-deadlines-7212323b/report.json) and [mixed-case sharing](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/ETCHDNS-FORWARDING.md#s05-sharing-001) | Repeat the [two worker budgets](Technitium-Rust-DNS-Checks.md#q026--client-deadlines-on-a-shared-lookup) with callers joining a background worker and leaving before publication. |
| Q027 | open | [Signed stale answers and retry intervals](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-SIGNED-STALE.md), [TTL-zero refresh](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/CACHE-ADMISSION-REVIEW.md#pinned-ttl-zero-stale-refresh), [scoped denials](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-STALE-ZERO-DENIAL.md) including [IPv6 DoT and DoH/2](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/ipv6-encrypted-zero-denial/README.md), [failure reuse](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/FAILURE-CACHE-REVIEW.md#pinned-original-comparison) and [both referral recovery deadline orders](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/resolver-stale-referral-recovery-5cc9549.json) | Review [configured TTL differences](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/stale-ttl-d465cf5e/README.md) at zero and after failure. Compare [per-question backoff](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/ETCHDNS-FORWARDING.md#s05-failure-001-and-s05-forward-002) with the pinned server after a confirmed post-send timeout. Review differences in expired signatures, stale A versus empty NOERROR, TTL, ECS and DO. |
| Q033 | open | [Earlier forwarding review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/EXIT.md#q033-forwarding-and-validation), [S06 overlays](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s06/EXIT.md#q024-and-q033-routing), [DoT SNI](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/DOT-SNI.md), [Rust selector diagnostic](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/FORWARDING-INDEX.md), [original/index/prior-scan comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/forwarding-index-1024c3eb/report.json), [SIGHUP reload implementation and diagnostic](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/forwarding-reload-cd22bae4/README.md), [DoH/2 and DoQ reload tests at `08d85b18`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/forwarding-reload-current/README.md) and [DoQ view replay at `1029825c`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/doq-views-1029825c/report.json) | The indexed selector passed ten candidate runs against retained original controls. Six real-daemon reload regressions cover nonvalidating UDP, DoT, DoH/2 and DoQ replacement; the encrypted replacements are candidate-only. The shared-host diagnostic returned 38,448 valid replies across 12 trials and declares no performance margin. Explicit `dnssecValidation=true` (unsupported and rejected), pinned-original encrypted reload comparison, native authority integration, target-load qualification, compiled MC/DC and independent review remain open. Extend `S05-FORWARD-001` beyond the pinned-original nonvalidating UDP run. For `S05-FORWARD-005`, review session isolation, cancellation and peer capacity through draining. Repeat through live authority view selection and publication in S06. |
| Q043 | open | The [ECS guide](Technitium-Rust-DNS-Checks.md#q043--ecs-cache-scope-selection) distinguishes [exact-source reuse](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/exact-overlap-routes/README.md), [both publication orders in one view](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/broad-first-routes/README.md), [source classification and caps](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/special-source-cap-routes/README.md) and [broad expiry](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/broad-expiry-routes/README.md). The two-view trials verified [narrow-first overlap](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/overlap-views/README.md) and [source-zero expiry](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/source-zero-views/README.md) on IPv4 and IPv6 upstream sockets at all 12 positions. | Test held broad-first publication and negative transitions across views. Vary [source-zero](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/source-zero-routes/README.md) publication order. Repeat [static view checks](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/short-source-views/README.md) through reconfiguration, including [absent peer ECS](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/absent-peer-ecs-views/README.md). Review disclosure, echo, scope choice and [validation work](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/COMPATIBILITY-ADJUDICATION.md) separately. See [remaining Q043 checks](Technitium-Rust-DNS-Checks.md#remaining-q043-checks). |
| Q044 | open | [Positive original baseline](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pinned-pq-positive/README.md), [algorithm and policy suites](Technitium-Rust-PQ-DNSSEC.md#current-status), [BIND mixed-view rollover](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/PQ-DNSSEC-BIND-KSK-VIEWS-921E83B.md), [PowerDNS comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-powerdns-recursor-a7330b6.json) and [algorithm-19 KSK rollover](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/pq-dnssec-mtl-ksk-a7330b6.json). The [ECS request and denial controls](Technitium-Rust-DNS-Checks.md#signed-denials-and-validation-schedules) use classical signatures. | Review AD with DO clear. Exercise invalid cross-zone proofs and divergent policy decisions during rollover. Complete applicable original comparisons, decision mapping and independent review. |

Q009, Q010 and Q031 have [resolver reruns](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/EXIT.md#integration-reruns-and-discrepancies). The [S06 native reruns](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s06/EXIT.md#view-isolation-and-signed-forwarding) exercise the authority and view boundaries. Repeat settings activation in S09. For Q011 reruns, start with a cold RD-enabled query, then add a complete native answer. Require the authoritative RRset and AA flag, zero remote work and a working peer control.

### Authority and transport decisions

The [authority and transport checks](Technitium-Rust-Authority-Checks.md) cover 18 cases from the Knot DNS comparison. The [register](Technitium-Rust-Behaviour-Questions.tsv) records Q034–Q037 as resolved for eight cases in the [original S06 review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s06/EXIT.md). The ten cases under Q038–Q042 remain open at S07, S10 and S15. The integrated S06 rerun still requires review. Keep the existing Technitium references for compatibility. Record Rust-specific requirements and optional interoperability observations separately. No dependency, service, production setting or previous acceptance record changes here.

1. Begin with Q011 and a working peer control. Stage zone changes against the last committed generation. Publish only validated, durable state. Track catalogue ownership separately from the DNS name.
2. Keep draft DELEG interpretation disabled by default. Preserve unknown data and prove ordinary referrals work independently. Recheck draft and registry changes before testing optional behaviour.
3. Reuse S02 and S03 adapters for bounded decoding and encrypted listener regressions. S06 is the first gate for the new cases. Keep earlier acceptance scoped to its original evidence.
4. Keep key recovery separate from signing authority. Use independently anchored DNSSEC evidence. Treat `kdig` as an optional diagnostic. Retain the socket implementation regardless of any acceleration experiment.

### Optional DNSCrypt transport

The [DNSCrypt implementation and verification plan](Technitium-Rust-DNSCrypt.md) defines separate S03, S04, S05, S09, S14 and S15 extension cases. Keep the existing Technitium scope and S07 sequencing. Enable the daemon with the dnscrypt feature. Use the existing socket limits and dispatcher after decryption. Keep cryptographic state separate from DNS response caches and bind discovery to a configured provider. The default daemon has no DNSCrypt runtime dependency. Record independent peer results separately from compatibility evidence.

The [loopback control panel](Technitium-Rust-DNSCrypt.md#local-management) is a second opt-in. The daemon reads role tokens at startup and routes public status and reload requests through the same bounded listener task that handles expiry and SIGUSR2. The offline provider seed stays outside the daemon. Under per-peer TCP pressure the shared accept loop yields once, reaps finished sessions and checks the same limits again. The [extension review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/dnscrypt/REVIEW.md) records burst loss and outstanding coverage work. Keep S09 and S15 acceptance independent.

## 5. Implementation slices and release gates

The [material improvement implementation tracker](Technitium-Material-Improvements.md) records the current S00/S01/S02 tooling, S04 feed-generation extension and S06 authority views and live local review. Q046–Q049 keep their new evidence and review obligations open. Historical acceptance retains its original scope. S07 sequencing is unchanged.

The file ledger maps source paths to proposed slices. S00 establishes the reference and the first testable contract before production coding. Each later slice adds cases for its own scope before implementing the corresponding behaviour. Close a slice only when its exit criteria and the [shared acceptance rules](#acceptance-and-upstream-changes) hold.

### S05 and S06 candidate follow-up

Use the [resolver handoff](#s05-verification-and-s06-handoff) for the latest
scoped comparisons. Preserve the [failed exchanges and earlier integration runs](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/PLAN-HISTORY.md#integration-and-regression-history)
as regression inputs. Match client and upstream DO, CD, validation, signatures,
cache state and peer work independently. Recheck Q046, Q048 and Q049 on the
integrated build before advancing to S07.

The [route and cache trials](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/ROUTE-AND-CACHE-TRIALS.md) cover optional client admission and passive scheduling in S05. Keep both switches disabled by default. Cache restore remains an isolated experiment. Proof reuse depends on Q040.

The [DoT comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/DOT-CONNECTION-PROFILE.md#bounded-sequential-reuse) covers the selected forwarding path only. Keep S05-DOT-REUSE pending. The [cache observations and publication checks](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/SCOPED-REFRESH-AND-PUBLICATION.md) cover a subset of Q027 and Q043 plus S06-PUBLISH-001. A matching test result does not approve any deviation. See the [historical build identities](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/PLAN-HISTORY.md#integrated-replay-at-98bbd67).

### Gate status and scope

The [S04 addendum](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s04/REVIEW-02.md) reconciles the H3 fixtures and Q022 retention checks; the original server’s internal per-feed check times remain unobserved. For every deliberate improved-behavior difference, implement the intended Rust result and a regression that exercises it. Record the exact field, independent original observation or explicit evidence gap, intended result, reason, case ID, implementation, regression and review status in the [compatibility deviation register](Technitium-Rust-Compatibility-Deviations.tsv). Keep the entry pending until the integrated candidate comparison and independent review are complete. The offline evidence verifier checks linked files, not behavioral coverage or approval. [Q038](Technitium-Rust-Authority-Checks.md#q038-updates-and-transfer-recovery) is the next S07 authority gate after S05/S06 integration review.

Use `open` for the current unaccepted work, `planned` for later work, `blocked` for a named unmet prerequisite and `accepted` only with a linked review record. Update this table and its supporting record together. Keep the evidence for any reopened slice, explain what changed and reassess dependent slices. A prototype or successful command alone cannot change a status.

The [`2cb17e64` transport inventory](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/current-refresh-2cb17e64/README.md) records four admission-option, four listener and three HTTP size candidate pairs. All eleven await independent review. The [separate review of `canonical_peer`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/canonical-peer-condition-pairs.md#independent-review-disposition) accepted two daemon pairs for address-family and IPv4-mapped address handling. The [inventory review](Technitium-Rust-Decision-Coverage.md#transport-and-listener-evidence-at-2cb17e64) leaves the release-wide denominator open.

For Q045, the [Rust-only replay at `1029825c`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/current-refresh-1029825c/multi-interface-udp.json) checked 16 replies across two runs. The [paired captures](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/Q045-REVIEW-HANDOFF.md) at `4d2ce223` and `b044931f` matched all 16 client DNS response pairs per build. Rust preserved the queried endpoints. Each C# run used ephemeral IPv6 source ports. The cause of the source-address variation is unknown. The [scoped compatibility decision](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/Q045-DEVIATION-DISPOSITION-REVIEW.md) is approved; measured release coverage and S03 acceptance remain open.

See the [earlier S00–S04 revalidation](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/PLAN-HISTORY.md#early-slice-revalidation) for historical transport inventories, codec checks and policy observations.

| Slice | Status | Deliverable | Exit gate |
|---|---|---|---|
| S00 | [accepted](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s00/review-2026-12-15/ACCEPTANCE.md) | Build the matched .NET reference, record build provenance and licence/SBOM inventory, map source/API/RFC scope and capture the TTL pilot | Both projects build together with recorded source and assembly identities. Two captures agree on all 24 IDs and the comparator rejects all four negative controls. Review and freeze the results. Resolve Q001–Q007 and any further pilot requirements. |
| S01 | open | Rust workspace, daemon lifecycle, Linux test package, CI, lints, resource budgets and offline fixture reader | The [historical review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s01/REVIEW.md) retains its original scope. The [resource-report extension](Technitium-Material-Improvements.md#resource-reports) reopens this gate under Q046. The [Q046 replay at `6aea7979`](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/material-improvements/q046-ownership-follow-up.md#current-candidate-replay-at-6aea7979) matched 13 fields against [pinned-original telemetry](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/material-improvements/original-resource-reporting/README.md). Verify the remaining upstream owners and iterative behaviour, run locked workspace checks on 1.99.1, reconcile configured limits and observed ownership through cancellation and shutdown, and complete independent review. Offline self-tests must reject invalid evidence and distinguish no events from missing observation (Q008). Run the [offline API check](Technitium-Rust-API-Checks.md#offline-drift-check). Keep private administration defaults and unsupported measurements explicit. |
| S02 | [accepted](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s02/ACCEPTANCE.md) | TTL parser and formatter, DNS wire and private record codecs, suffix index and legacy reader skeleton | Replay the TTL pilot and independent boundary cases. Prepare the Q021 compressed SOA and response size fixtures. Verify private and unknown record bytes and binary version branches. Fuzz malformed inputs and reject panics. Compare the [TTL exercise](Technitium-Rust-Decision-Coverage.md#first-exercise-with-the-ttl-formatter) with actual Rust guards. Inventory legacy format decisions separately. |
| S03 | open | UDP/TCP/DoT/DoH/DoQ, request context and ordered hooks | The [original S03 review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/EXIT.md) resolved Q009 ([recursion and call counts](Technitium-Rust-Decision-Coverage.md#first-dns-exercise)), Q021 (unsigned UDP and TCP replies) and Q031 (outbound source changes and reuse). Repeat Q009 in S05/S06, Q021 with signed replies and transfers in S07, and Q031 in S05/S09. Q045 requires review of the [wildcard UDP comparison](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/WILDCARD-UDP.md) and the [two-interface comparisons](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/multi-interface-udp/README.md). Review the [transport inventory and candidate pairs](Technitium-Rust-Decision-Coverage.md#transport-and-listener-evidence-at-2cb17e64) and the [`2cb17e64` refresh](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/current-refresh-2cb17e64/README.md). Check framing, truncation, retries, proxy trust, limits, cancellation, hook order and TLS, HTTP and QUIC behaviour over real sockets. Review the optional [TLS hybrid key-exchange policy](Technitium-Rust-TLS-PQ.md) separately. |
| S04 | open | Core policy, advanced blocking and forwarding, independent client groups, domain and regex lists | Import a synthetic configuration. Replay overlapping IPv4/IPv6 groups, listener precedence, allow/block and CNAME decisions. Vary listener port and address separately. Prepare the Q033 domain precedence fixtures. Retain the Q022–Q024 reviews for their recorded scopes. Resolve [Q047](Technitium-Rust-DNS-Checks.md#q047--feed-edits-during-refresh) for configuration changes during a download. Check per-feed recovery, rule attribution and before/after policy decisions. Review any difference from the proposed retention of the last valid rules. |
| S05 | open | Resolver, forwarding, DNSSEC validation, delegation, negative cache, stale serving and prefetch | Recheck the selected Hickory adapter in the integrated candidate. Compare signed and unsigned chains, concurrent views, expiry, cancellation, validation failures and EDE. Vary view and validation state independently. Prove which peer handled each view even with identical answers (Q010). Recheck admission, sharing and counter deltas under background load (Q025 and Q026). Qualify validation reuse, adaptive forwarding and ordinary denial corrections in the integrated build. Resolve Q027, Q033, Q043 and Q044, including [indexed forwarding](Technitium-Rust-Operational-Resilience.md#q033--forwarding-precedence-and-validation). Repeat Q009 and Q031 through the resolver. Verify memory and work limits, distinct deadlines and recovery after a stale answer. |
| S06 | open | Authoritative zone types, special zones, lookup, metadata and catalog basics | Compare wildcards, delegations and negative answers. Round-trip zone files and rerun recursion and view tests with real local authority (Q011). Repeat Q024, Q025 and Q033 with real local data and native forwarding zones. Resolve [Q048 and Q049](Technitium-Rust-Authority-Checks.md#authority-view-and-online-publication-extensions) for client- and destination-prefix selection, scoped removals and live approval. Reassess the merged resolver and authority path before accepting the integrated candidate. See the [prior scoped review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s06/EXIT.md) and [historical integrated rerun](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/INTEGRATION-2026-12-18-6CF6A41.md). |
| S07 | planned | NOTIFY/UPDATE/AXFR/IXFR, secondary refresh, TSIG complex cases; [partial original UPDATE capture](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s07/UPDATE-PERMISSION.md) and [AXFR/IXFR baseline](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s07/ZONE-TRANSFER.md) | Test prerequisites, serials, peer authorisation and transfer interoperability. Confirm refused updates leave RRsets and serials unchanged. Recover interrupted transfers. Repeat Q021 with TSIG and IXFR. |
| S08 | planned | Metrics, query logs, stats, dashboard data, structured error diagnostics | Resolve Q028 and repeat Q023 for redaction. Verify provenance and per-client counters through cache hits and shared work. Bound telemetry cardinality, queue loss and history pages; exercise privacy before persistence, retention and pagination during concurrent arrivals. Follow the [Pi-hole-informed Q028 extensions](Technitium-Rust-DNS-Checks.md#q028--origin-of-blocked-answers). |
| S09 | planned | v15 management API, distinct UI, RBAC, tokens, TOTP, LDAP, OIDC and import/export | Reconcile the [method/path matrix](Technitium-Rust-API-Contracts.tsv) and fallback. Run the [eight API scenarios](Technitium-Rust-API-Checks.md#mandatory-scenarios) and resolve Q013–Q020. Test authentication and operation permissions independently. Compare responses and post-state, including denied writes. Test [record expiry across restart](#record-expiry-across-restart) (Q012), restore and API client interoperability. Resolve Q029 for listener rollback and repeat Q031 through settings changes. If enabled, verify the optional Q024 preview against the independent S04 comparison. Repeat Q022 with concurrent feed edits using `S04-LISTS-001`. Check candidate-only operator metadata and prohibited edits under Q029 while preserving v15 payloads. |
| S10 | planned | Authoritative signing, key lifecycle and denial proofs | Check signed-zone interoperability, rollover eligibility, retirement, recovery and migration of test keys. Resolve [Q040–Q041](Technitium-Rust-Authority-Checks.md#q040-independent-dnssec-checks) for trust and key recovery. Repeat Q035 for signed zones and Q039 for signing schedules. |
| S11 | planned | DHCPv4 scope/lease/options, dynamic DNS | Use an isolated segment. Import a test scope and reconcile leases and DNS after renewal, expiry and restart. Resolve Q032 for reservation ownership and A/PTR conflicts. |
| S12 | planned | Full first-party app parity, app config schemas, optional extension runtime | Verify hook order and configuration for each app. Repeat S09-API-008 with the actual test app. Report ABI gaps. Test quotas, timeouts and worker failure where applicable. |
| S13 | planned | Cluster primary-secondary, replication/catalog, cross-version promotion | Verify identity, certificates, repeated sync, staged configuration, failure and promotion. Resolve Q030 for selective replication and checkpoint recovery. Demonstrate mixed-version operation separately. Repeat Q034 catalogue ownership on the secondary. |
| S14 | planned | Linux/ARM64 packaging, Windows parity if in scope, migrations/rollback | Exercise the Linux test archive with [S14-PACKAGE-001](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/packaging/linux/README.md). Repeat the [installed systemd lifecycle](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/packaging/linux/README.md#installed-service-checks) on disposable x86-64 and ARM64 hosts. Test clean install, upgrade, restore and interrupted migration with least privilege. Replay S09-API-006 for selective restore. Repeat Q029 and Q030 under the installed service. Verify rollback and disclose platform gaps. Repeat Q041 with backups. Record the tested operating system and CPU support matrix for Q042. |
| S15 | planned | Release hardening, independent conformance, differential and performance reports | Reconcile all mandatory cases, unresolved questions and reviewed differences against the release build. Rebuild decision totals for each release configuration and review every open gap. Repeat the [load and recovery checks](Technitium-Rust-DNS-Checks.md#performance-and-release-replay). Reconcile the [operational resilience cases](Technitium-Rust-Operational-Resilience.md) and required integrated reruns. Verify upstream drift, resource limits, independent security review, SBOM, signed artefacts and rehearsed rollback. Repeat Q037 under sustained load. Resolve [Q042](Technitium-Rust-Authority-Checks.md#q042-socket-performance-and-optional-acceleration) on ordinary sockets. Record the case for adopting or deferring acceleration. |

The [transport counters](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s03/TRANSPORT-COUNTERS.md) add operational
observations and reopen source-bound coverage for the changed implementation.
The [earlier S03 release counts](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/PLAN-HISTORY.md#early-slice-revalidation) apply to their recorded build.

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

The register lists 13 cases for Q029–Q033. Run the [12 core resilience cases](Technitium-Rust-Operational-Resilience.md), including [DoQ reuse across views](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/DOQ-REUSE-AND-CACHE-PRESSURE.md#s05-forward-005) (`S05-FORWARD-005`). Track the supplemental `S05-SOURCE-ADMISSION` check under Q031 and the optional `S05-FORWARD-004` padding trial under Q033 separately. The first gate checks its own component. Preserve each later integration result separately under the same case ID with the backend, build and run identified. The new cases exercise existing behaviours and leave the API inventory unchanged.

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
- **CI.** The [verification workflow](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/.github/workflows/verify.yml) checks the migration plan and API matrix, replays reviewed fixtures and runs the locked workspace build on Rust 1.99.1. Use [the test runner](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/tools/run_workspace_tests.py) for locked offline tests with private temporary paths. Test the supported feature combinations. Keep reference capture in a separate job with explicit inputs. Verify no reference executable or service is required by the release build.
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

The [original audit](Technitium-Rust-Source-Audit.md) verified all 576 Technitium paths and 537 of 539 Hickory paths at the audited commits. Two Hickory binary fixtures remain excluded. The Hickory ledger covers the development snapshot. The [resolver trial](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/RESOLVER-SPIKE.md) identifies the release and features tested separately.

The [S00 review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s00/review-2026-12-15/ACCEPTANCE.md) freezes the paired source build and 24 TTL outcomes. [S02](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s02/ACCEPTANCE.md) records Rust replay. Reuse those fixtures under the [drift rules](#acceptance-and-upstream-changes). The [S05 review](https://github.com/arthurianresolve/technitiumdns-rs/blob/962488e022eb32fddeefd7e05c2ee1eef2fcf919/evidence/s05/EXIT.md) accounts for refresh requests, signed expiry and upstream differences. Keep functional acceptance separate from release coverage, conformance, performance and deployment approval.

