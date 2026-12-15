# Rust-native Technitium DNS: proposed architecture
**Version:** 0.1 architecture decision proposal | **Date:** 15 December 2026  
**Evidence baseline:** Technitium-Rust-Source-Audit.md, Technitium-Rust-File-Audit.tsv, API and RFC inventories.  
**Status:** Proposed, not implemented or benchmarked. All architecture decisions below require approval/review.

## 1. Decision

Build a GPL-3.0-or-later **Rust-native modular monolith with an explicit compatibility boundary**. Use selected Hickory crates beneath internal adapters. Do not fork the entire Hickory server, port the C# class hierarchy or put every application in a microservice. Avoid unnecessary reimplementation of DNS wire parsing, TLS, QUIC or cryptographic primitives. The high-value differentiators are Technitium-compatible orchestration, policy, zone models, persistence, management and cluster semantics.

Target Linux x86_64 first for Proxmox and ARM64 second for Raspberry Pi; defer Windows tray/installer to parity phase. Use Rust edition 2024, stable toolchain pinned in `rust-toolchain.toml`, an explicitly declared MSRV after dependency validation, locked dependencies and reproducible build metadata. This is a scope and platform recommendation; no user-specific installation examined.

### Architectural choices and alternatives

| Decision | Preferred approach | Alternative and selection gate |
|---|---|---|
| DNS foundation | Hickory proto/net adapters; evaluate stable v0.26.4 resolver | Custom iterative resolver if demonstrable local delegation, view/ECS, DNSSEC/cache and forwarding requirements cannot be met without maintaining large forks |
| Runtime | Tokio; bounded tasks, bounded channels, async I/O | Multi-runtime or io_uring only after measured benefit and operational review |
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
| `tdns-transport` | UDP/TCP/DoT/DoH2/DoH3/DoQ, PROXY and interface binding; per-client limits, framing and deadlines. Own ingress and egress interfaces separately. |
| `tdns-authority` | Suffix index, zone/node/record metadata, local zone answers, delegation, wildcard, updates/transfers, secondary lifecycle. |
| `tdns-policy` | Global allow/block, advanced groups, regex and domain list parsing, conditional forwarding plans, shadow ECS replacement, split-horizon rule evaluation. |
| `tdns-cache` | RRset/provenance/negative/failure cache, prefetch/stale, cache browsing/export and single-flight. Never cache arbitrary client-transformed response without a complete view key. |
| `tdns-resolver` | Resolver orchestration, forward/iterate selection and deadlines; Hickory adapter or custom iterative backend. Depends on authority/cache/transport via narrow interfaces. |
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
| `tdns-testkit` | C# oracle bridge, deterministic authorities/upstreams, corpus replay, property/fuzz, chaos and performance harness. Dev-only. |

Crate boundaries are provisional. Coalesce trivial crates into modules if ownership overhead exceeds benefit. Maintain dependency direction and forbid cycles. The logical model matters more than a specific crate count.

## 3. Request engine contract

Baseline source evidence A01–A05 drives this sequence:

1. Ingress performs framing, bounds, transport authentication, trusted proxy checks, endpoint identity, transport and client limits. Construct an immutable request context. No caller-supplied proxy metadata accepted without trusted ingress configuration.
2. Run ordered request-controller hooks at the corresponding upstream stage (including drop/refuse outcomes). Handle parse/name validation, TSIG and EDNS according to signed/unsigned path. Authenticated requests carry a typed TSIG key identity rather than a password.
3. Dispatch opcode/query type. UPDATE/NOTIFY/XFR use dedicated permissioned handlers. Standard query validates one IN question and appropriate special QTYPE handling.
4. Consult local authority and authoritative app arbitration, respecting source behavior on complete answer and more-specific referrals. Authoritative outcome can be answer, negative, referral, conditional-forward intent, app intent or fallthrough. CNAME/ANAME/ALIAS follow-up resolution is bounded and retains context.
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

The existing advanced forwarding app uses shadow ECS for group cache separation. Represent this with explicit internal `PolicyViewId` and route/validation generation instead of conflating group identity with public ECS. Keep genuine upstream ECS source/scope separate. Preserve observed compatibility behavior, but never transmit private group markers by default. Share cached secure RRsets only where semantics are proven equivalent. Separate final user-policy synthesized responses from resolver caches. View changes and upstream/validation changes invalidate or segregate relevant namespaces. Do not blindly wrap a Hickory response cache that keys by Query; verify scope within each instantiation/adapter. Bound cache by bytes plus entries, and independently bound in-flight work. Track cache age using monotonic time and persist necessary wall-clock metadata safely across restart.

Single-flight shares eligible raw resolution only. Waiter cancellation should not cancel work still needed by others. Foreground queries, prefetch, refresh and health checks have bounded budgets and explicit priorities. Durable cache is optional initially; choose a migration policy that can flush/rebuild cache without losing authoritative/config state.

### Storage and transactional changes

- Immutable versioned snapshots for authority/policy reads (candidate `arc-swap` or std-backed equivalent). Management writes construct/validate a candidate and commit atomically; publish only after durable acknowledgement. Separate dynamic lease and zone update writers with serialized transactional semantics.
- Choose one authoritative durable store (candidate SQLite with transactions and restrictive file modes) after testing write patterns, crash handling, export and backup. Avoid persistence on the hot path for ordinary query cache. Can use local files for replaceable blocklist/cache artifacts with bounded atomic staging. Do not assert SQLite is uniquely suitable or preselect a database schema before source-format inventory.
- Separate binary legacy parser from model. Decode independently versioned DC/WC/AS/CL/DZ/CZ/SC/LS and nested formats using bounded reads and explicit endianness/short-string rules. Produce a migration report for unsupported fields. Preserve exact original backup read-only, encrypted as appropriate. Import only into isolated candidate state. Do not overwrite or automatically export to existing C# config folder.
- API contract adapter maps request/response field names and compatibility error behavior without coupling to repository types. Require permission checks for every mutation and resource. Separate public DNS/DoH listeners from admin interface, TLS and credentials; no silent trust of reverse-proxy identities.
- Cluster sync: authenticated primary/secondary, monotonic generation, idempotent transfer, staging and conflict handling; matching legacy cluster wire format is an explicit milestone. Separate config sync from authoritative transfer, cache, DHCP leases and log data as the respective contracts demand. Avoid active-active state assumptions.
- DHCP lease changes and A/PTR updates use durable state plus an idempotent outbox/reconciliation contract if they span storage boundaries. DHCP disabled by default until tested.

## 4. Dependency reuse assessment

The source evidence supports candidate modules, not final dependency approval.

| Dependency | Use | Gate |
|---|---|---|
| hickory-proto | high-priority candidate for standard DNS wire/model and DNSSEC record primitives | Numeric private RR differences, compression, TSIG, unknown data, ECS/EDE, record/zone parser differential tests |
| hickory-net | candidate for upstream transports with controlled features | proxy protocol, SOCKS/HTTP proxy routing, source bind, interface, connection reuse, retry, TLS/QUIC/H3 semantics |
| hickory-resolver with recursor feature | **conditional** candidate for iterative/forwarding engine | source injection/cache/delegation contracts, view isolation, DNSSEC validation, NTA/anchors, RFC9520, QNAME minimization, resolver work bounds and traceability |
| hickory-server | use as reference/test peer and potential focused components | architecture mismatch for zone types, app orchestration, API, cache/policy; no whole-server dependency by default |
| Tokio/rustls/quinn/h2/h3 | runtime and network candidates already visible in Hickory manifests | use minimal unified feature set; platform/build/security and interop tests |
| aws-lc-rs (Hickory main) and crypto-provider candidates | reviewed cryptographic provider, no new cryptographic primitives | selected stable crate/provider algorithm coverage, MSRV, build/licensing review, side-channel and key-lifecycle assurance |
| axum, serde, tower, arc-swap, rusqlite | proposed management/config/snapshot/persistence choices | prototype API/persistence concurrency; source audit does not prove suitability |
| ipnet, regex or trie alternatives | address/policy index | prove longest match, regex parity (including .NET syntax differences), bounded CPU/memory |
| tracing + structured metrics | observability | classify EDE/upstream errors, privacy filtering, bounded labels/cardinality, export/query conventions |
| wasmtime or supervised CLR sidecar | future external app compatibility | resource capabilities/security review; no promise of automatic DLL compatibility |

### Resolver decision spike (hard stop before building S05)

Pin release v0.26.4 (after dependency/advisory verification) and create two interchangeable adapters: (1) stable Hickory Recursor with `ConnectionProvider` where sufficient, (2) a mocked resolver to validate our contract before any custom engine. Verify that custom local authority and conditional forwarding semantics can be injected, correct cache/provenance can be observed, view partitions are reliable, recursive and forwarding mode cancellation is accountable, and validation status/EDE is available. If essential parity would need a long-lived deep fork, select custom iterative orchestration using Hickory wire/net and vetted validation primitives, document the gap and get approval. Do not declare a custom resolver inherently safer.

## 5. Implementation slices and release gates

The ledger assigns each path to these slices. S00 must close evidence gaps before production coding; slices can be parallelized later when explicitly authorised. Each slice must produce traceability from file/symbol to requirement, test, expected baseline result, actual candidate result and any accepted difference.

| Slice | Deliverable | Exit gate |
|---|---|---|
| S00 | Pin compatible release pair, licence/SBOM inventory, build oracle, reproducible corpus, requirements/API/RFC mapping | Both original repos build together; immutable source/build IDs; no unresolved mandatory contract; fixture provenance |
| S01 | Rust workspace, CI/lints, daemon/service lifecycle, resource policy | repeatable locked build; bounded graceful shutdown, no default public admin, Linux test packaging |
| S02 | Wire/name/private record and binary codec adapters; suffix index and legacy reader skeleton | standard/private RR and unknown data golden bytes; malformed fuzz; config parser branch/magic tests; no panic on invalid input |
| S03 | UDP/TCP/DoT/DoH/DoQ transports, context and engine request/hook skeleton | DNS frames/TLS/QUIC/HTTP semantics, proxy trust, truncation/retry, cancellation and limit tests; hook trace contract |
| S04 | Core allow/block, advanced blocking/forwarding, client groups, domain and regex lists | reference test policy/route/precedence; per-view and ECS non-leakage; list refresh resilience; user environment's configuration import |
| S05 | Iteration/forwarding adapter, cache/delegation/negative/stale/prefetch, DNSSEC validation | resolver spike decision, deterministic signed and unsigned chain parity; concurrent cross-view tests; bounded cache/load; failure + EDE matrix |
| S06 | Authoritative zone types, special zones, lookup, metadata and catalog basics | authoritative response parity with wildcards/delegations/negative answers and zone read/write roundtrip |
| S07 | NOTIFY/UPDATE/AXFR/IXFR, secondary refresh, TSIG complex cases | RFC/prerequisite/serial and transfer interoperability; authenticated negative path; fault-injected recovery |
| S08 | Metrics, query logs, stats, dashboard data, structured error diagnostics | provenance and counters verified against fixtures; queue overload bounded; privacy and retention tests |
| S09 | v15 HTTP API compatibility, distinct UI, auth/RBAC/token/TOTP/LDAP/OIDC and import/export | tests for all scoped routes, success/error/auth/permissions; direct API-client interoperability; backup restore; unauthorized mutation rejected |
| S10 | Authoritative signing, key lifecycle and denial proofs | signed-zone interoperability; key rollover/time/retirement + recovery fixtures; original key material migration verified |
| S11 | DHCPv4 scope/lease/options, dynamic DNS | isolated test segment only; lease and DNS consistency across crashes/renewal/expiry; original scope import |
| S12 | Full first-party app parity, app config schemas, optional extension runtime | per-app hook/config tests; explicit ABI and unsupported plugin report; quotas/timeout/crash isolation tests for external runtime |
| S13 | Cluster primary-secondary, replication/catalog, cross-version promotion | identity/cert, sync idempotence, staged config, failure and promotion; mixed deployment only if separately demonstrated |
| S14 | Linux/ARM64 packaging, Windows parity if in scope, migrations/rollback | clean install, upgrade, backup/recovery, least privileges, documented unsupported platform functionality |
| S15 | Release hardening, independent conformance, differential + performance suite | mandatory requirements closed, approved explicit differences, SBOM, signed artefacts, rollback rehearsed, security review |

Do not treat S04/S05 as deployable without basic authority, management and telemetry. A practical home-network pilot includes S00–S06, minimum S08/S09, and package/validation subset of S14/S15; leave DHCP and cluster disabled until separately accepted. Full replacement requires later slices too.

### Acceptance test strategy

**Oracle:** two independent isolated upstream reference nodes pinned to a compatible release; test data owned/generated for the corpus (no production secrets). Deterministic authoritative DNS test hierarchy, controlled TLS/DoH/DoQ stubs, fake clocks/seeded randomness, malformed inputs and fault injection. Differential harness compares parsed DNS response (RCODE, header flags, RRsets, TTL tolerance, EDE, owner names, wire behavior where required), decision traces, zone/cache state and API shapes. Normalize only legitimate nondeterminism, not substantive differences. Keep expected deviations with rationale; do not encode security bugs as required compatibility.

**Critical decisions:** explicitly enumerate and design MC/DC for recursion access, policy precedence, view partition, validation status, transfer/update authorization, migration and authentication decisions. Target 100% MC/DC of designated project-owned decisions subject to validated tooling; validate with your rust-MCDC tool in a pilot, not assume tool support for all Rust constructs. Unit/property/conformance/fuzz tests supplement coverage; run Hickory's independently relevant RFC/conformance cases and standards-focused fixtures after confirming licence and applicability. Fuzz standard and private DNS parser, EDNS/TSIG, list/parser, binary legacy reader, archive, API input, DHCP options; use time/memory limits.

**Quality/security:** prohibit project-owned unsafe by default via crate-level lint (document narrowly reviewed platform exceptions if needed); do not claim transitive crates have zero unsafe. No intentional panic on untrusted input. Audit dependencies/advisories/lockfile, threat model, secret storage, privilege and TLS trust, sandbox capabilities, auth permissions, DNS cache poisoning controls and request/resource amplification. Independent security assessment before external exposure. The source audit itself is not a vulnerability assessment.

**Performance:** Benchmark original and Rust candidate on VM108 or a dedicated equivalent host with identical CPU allocation, zones, blocklists, upstreams, transport, cache state and DNSSEC settings. Use controlled upstreams and synthetic/sanitized workloads. Measure cold/warm hit/miss, forwarding and iterative, policy groups, recursive timeout/overload, mixed UDP/TCP/DoH, memory RSS/peak, CPU, throughput and p50/p95/p99 latency, cache hit rate and loss/error rate. Record confidence intervals/repeats, durations, network variance and software versions. Do not promise percentage improvements before measuring. Require non-regression for agreed target loads and bounded operations under adverse inputs, then set optimization targets from results.

**Operational deployment:** keep CT100 (dns1) and CT103 (dns3) unchanged; use VM108 for Rust build/CI/coverage. New isolated LXC or VM for Rust candidate with its own address/ports and configuration copy. Conduct synthetic differential tests then opt-in test clients; no LAN DHCP or production cluster joins. Shadow only sanitized/authorized traffic and never duplicate updates. After success, canary a noncritical client group, then staged resolver fallback rollout with explicit rollback; confirm backup DNS still available. No current infrastructure change is authorized by this proposal.

## 6. Reproducibility and residual uncertainty

All architectural patterns here are proposals; the audited code provides evidence of behavior, not proof of semantically complete port boundaries. The full file ledger covers 576/576 Technitium paths with hash matches, plus 537/539 Hickory verified files. Two Hickory binary key fixtures require recovery. Current default branches might not correspond to the same released DLLs. No dependency was compiled, no actual configuration imported, no feature/RFC test executed and no performance numbers established. The UI will be distinct, not an indistinguishable reproduction. The release tag v0.26.4 received six spot checks only; use a fresh complete release checkout and conformance tests for dependency approval.

**Recommended next work:** author S00 as a dedicated repo with source revision manifest, architecture decision records, acceptance contracts, original reference builds, a small ANAME/FWD/APP/unknown-record compatibility corpus, two upstream test views, and the controlled Hickory resolver decision spike. Approval of the blueprint is not approval to modify CT100/CT103 or publish a repository.

