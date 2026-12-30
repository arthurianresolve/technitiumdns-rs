# S05 material improvements

This is the implementation and verification ledger for the eight requested
improvements. S05-A through S05-E are work groups. S05 acceptance and every
pending compatibility decision retain their separate gates.

The starting runtime has S03 connection pools, transport counters and encrypted
client admission. Its cache-state baseline is captured at `3c390ff5` using the
qualified stock runtime at `6733d6ad`: 13 schedules, 52 isolated trials, 72 daemon
executions and 108 direct cache snapshots. That baseline is preserved before
production implementation. New runtime changes reopen affected current-source
evidence; historical reports remain immutable within their recorded scope.

| Work group | Requirement | Existing capability and required work | Status |
| --- | --- | --- | --- |
| S05-A / P0 | Resolver observability | S03 exposes bounded transport/client snapshots. Add bounded resolver cache, stale, sharing, admission, refresh and upstream-work counters, with explicit event definitions and no client-controlled labels. | [All 16 counters checked in 72 native processes](stale-ttl-d465cf5e/README.md#cache-state-and-counters). Broader qualification open |
| S05-A / P0 | Foreground capacity protection | By default prefetch can occupy the full worker budget. Reserve foreground capacity and cap prefetch and refresh independently while preserving sharing and publication. | [Pinned one-worker comparison and mixed daemon pressure](background-87ce2fb2/README.md) verified. Independent review open |
| S05-B / P0 | DNSSEC validation reuse | The explicit validating adapter already has a bounded delegation cache. Trace the native validation path and add eligible delegation/DNSKEY reuse with trust, policy, lifetime and view isolation. | Opt-in bounded native DS/DNSKEY reuse added; signed and UDP regressions pass; review/comparison open |
| S05-C / P1 | Adaptive upstream selection | Passive health currently uses fixed 50-ms hedging and a ten-second recovery window. Add latency estimates, bounded recovery and configurable retries, retaining protocol/source/view identity. | Opt-in adaptive explicit-forwarder scheduling and physical peer regressions added; review/comparison open |
| S05-C / P1 | Independent stale-response TTL | The explicit-peer `StalePolicy` already separates reply TTL and retry delay. Add the equivalent native control, preserving authenticated-data lifetime enforcement. | [Configured comparison and signed expiry replay](stale-ttl-d465cf5e/README.md) complete. Independent review open |
| S05-D / P1 | RFC 8198 denial reuse | Prepare a bounded NSEC/NSEC3 proof-cache design, isolated proof corpus and failure cases. Independent DNSSEC review precedes proof admission and synthesis. | The [three signed schedules](denial-corpus-8564f04e/README.md) exercised 71 of 97 IDs. The other 26, remaining variations and George Dietrichsbruckner’s review are open. Aggressive synthesis remains disabled. |
| S05-E / P2 | Indexed ECS cache selection | Preserve exact-source fallback, scope-zero distinctions, expiry/accounting and per-view isolation. Compare a prefix-index candidate against the current scanner in representative daemon workloads. | A [source-bound dual-stack linear-lookup baseline](ecs-lookup-profile/README.md) now records two fresh processes, reversed IPv4/IPv6 order, and 40 view/scope/family combinations. No index is adopted; integrated-daemon cardinality and hit distributions plus paired index latency, memory, admission, expiry and churn remain unmeasured. |
| S05-E / P2 | Optional persistent positive cache | Evaluate cold-start benefit and I/O/memory cost. A candidate must enforce expiration, clock rollback handling, trust/configuration generation, isolation and admission budgets. | Measurement required before adoption |

## S05-A contract

Counters distinguish immediate cache reuse, requests needing worker work,
returned stale data, failed refreshes, caller sharing, rejected admission,
logical worker starts and physical upstream exchanges. Document denominators
and count locations. Counters saturate, use fixed cardinality, and remain
available through an operator snapshot consistent with S03 diagnostics.
No query names, client addresses or arbitrary peer labels belong in counters.

Configured foreground reservation applies to background prefetch and refresh.
Each background class has its own cap. Background admission must preserve
foreground seats and avoid consuming its queue. Existing same-key work remains
shareable, and caller expiry must preserve the admitted worker's publication
right through its deadline. Compatibility defaults and explicit zero/missing
configuration semantics must be stated and tested.

Use `S05-ADMISSION-001/002` and `S05-SHARING-001/002` for held-peer schedules,
independent limits, saturation, foreground progress, cache hits, late completion
and cancellation. Verify counters against controlled client/peer events and
direct task state. Measure overhead separately from functional evidence.

## Later verification gates

- **S05-B:** `S05-ECS-VALIDATION-WORK`, `S05-DNSKEY-REUSE`,
  `S05-PQ-DNSSEC-001/002`. Vary anchors, policy, view, key/signature expiry,
  failed validation, key rollover and configuration generation. Keep expected
  validation independent of Rust output. The recorded 32-versus-nine peer-work
  observation spans different answer partitions and supplies no direct speed
  verdict.
- **S05-C:** `S05-FAILURE-001`, `S05-FORWARD-002`, `S05-STALE-001/002`.
  Hold controlled peers at known latency/failure boundaries; observe actual
  attempts, recovery and sharing. Exercise stale TTL independently of refresh
  waits and failure/retry intervals, including signature expiry.
- **S05-D:** `S05-VALIDATION-002`, Q040. Review exact and interval proofs,
  closest encloser, opt-out, wildcard, aliases, zone boundaries, policy changes,
  proof/key expiration and bounded NSEC3 work before enabling synthesis.
  The [signed daemon replay](denial-corpus-608c18b5/README.md) covers 59 IDs
  in the [97-case corpus](RFC8198-REVIEW-CORPUS.json) across 11 families.
  The [audit correction record](RFC8198-IMPLEMENTATION-CORRECTIONS.md)
  covers ordinary validation. Review the timeout and RRSIG dispatch limits
  separately from the [six lifetime cases](denial-corpus-647fc959/README.md),
  the [six expiry and NSEC3 cases](denial-corpus-8564f04e/README.md),
  the remaining 26 IDs and proof-cache work.
- **S05-E:** `S05-ECS-001`, `S05-CACHE-ADMISSION-001`. Preserve all current
  selection/cleanup assertions; evaluate both families, views, overlapping and
  exact-source entries, expiration and memory accounting. Persistence tests
  include restart, corruption, partial writes, budget exhaustion and changed
  trust/configuration generations.

Performance adoption uses fixed equivalent workloads, independently attributable
builds, alternating paired order, declared sample counts/margins and retained
failed samples. Existing selector nanoseconds and cache-maintenance wins retain
their historical workload scope. Service limits and workload representativeness
remain explicit Q042 decisions.

For every intentional compatibility improvement, link the original observation
or evidence gap, desired outcome, reason, case, implementation and regressions
in the deviation register. Independent approval and integrated slice acceptance
remain open until the required comparisons and reviews are complete. Keep
unsupported current-build MC/DC sites visible and optional instrumentation
separate from the locked Rust 1.99.1 build.

## Implemented S05-A controls

Native `limits` accepts `foreground_reserved` (default 0, at most `workers`),
`prefetch_workers` and `refresh_workers` (unset means `workers`; explicit 0
turns off new work in that class). Both classes share `workers - foreground_reserved`
background seats and acquire an active worker immediately. They cannot queue.
The foreground queue retains its existing bound. Same-key flights can still be
joined at capacity; waiter admission continues to apply. A caller expiring or
cancelling does not revoke the worker's publication right. The [one-worker comparison](background-87ce2fb2/README.md)
matched the original queue and all 24 client replies with the new controls
omitted. Reserving the only worker let the miss proceed but prevented both
background updates. Keep at least one worker available for background
work when prefetch or stale refresh is required.

In [eight three-worker trials](background-87ce2fb2/README.md#mixed-udp-and-tcp-pressure),
the reserved seat served a UDP miss and TCP and UDP joiners, a queued
name and a retry before either background release. Each run reconciled
66 resolver requests, three joins, 48 rejections and nine peer exchanges.

`stale_reply_ttl` is optional (0 through 86400 seconds). Unset preserves the
prior retry-derived TTL or 30 seconds. It never changes `stale_secs`,
`stale_retry_secs` or `stale_wait_ms`. Existing rendering caps secure stale TTLs
at the remaining signature lifetime and refuses expired signatures.

In the [Q027 comparison](stale-ttl-d465cf5e/README.md), Technitium waited
for refresh at zero and advertised the reset interval after failure at 7.
Rust served stale at zero and retained 7 across both retry settings. The
[16 counters](stale-ttl-d465cf5e/README.md#cache-state-and-counters) reconciled
240 requests, including 100 stale responses, with 152 peer exchanges.
At [exact expiry](stale-ttl-d465cf5e/README.md#exact-signature-expiry) the
daemon withheld stale addresses and cached denials in all 20 processes.

`Service::counters()` returns a shared read-only handle. SIGUSR1 prints
`resolver_counters version=1 mode=native` after the S03 transport snapshot.
Sixteen fixed fields saturate at u64::MAX and store no names or addresses.
Snapshots are monotonic per field, without a cross-field transaction.
`requests` counts pool entry, while completed fresh cache returns increment
`cache_hits`; every other completed result increments `cache_misses`.
Cancelled calls need not have a completion counter. `stale_responses` counts
returned stale hits. `shared_lookups` counts callers joining a flight, excluding
internal prefetch attempts. Worker starts are split by class; refresh failures
include both background classes. Admission counters count rejected attempts,
including optional prefetch. `upstream_exchange_attempts` counts calls to the
native transport adapter, including validation work; transport-internal UDP
retries and TCP fallback are not separately counted as packets.
Explicit-peer diagnostics remain a separate follow-up; native metrics do not
claim to observe that path.

The six held-peer regressions are in
[background.rs](../../crates/tdns-resolver/src/pool/tests/background.rs).
The [operator test](../../crates/tdnsd/tests/transport_counters.rs) verifies an
actual daemon's cold/warm answers, one physical peer request, signal snapshots
and unchanged S03 output. These are candidate regressions, without reference
comparison, load or MC/DC credit. Production changes reopen the nine preserved
baseline campaigns until their applicable assertions are replayed.

S05-A verification on the changed worktree used locked Rust 1.99.1:
129 resolver library tests passed (one existing profiling test ignored), the
six new held-peer/TTL cases passed separately, and both daemon transport/resolver
snapshot tests passed. `cargo fmt --all -- --check` and Clippy on resolver/daemon
all targets with `-D warnings` passed. Full workspace/feature verification and
source-bound integrated replay remain subsequent gates. No performance claim
is made. New critical worker/TTL decisions are explicitly inventoried as
unmeasured in the decision scope.

## Implemented S05-B reuse

Set `validation_reuse_entries` to 1..256 to enable positive authenticated
DS/DNSKEY reuse; default 0 disables it. `validation_reuse_bytes` defaults to
256 KiB and accepts 1 KiB..4 MiB **per configured route**. A route's ECS variants
share this budget; separate routes, views and setup generations allocate
separate stores. The native iterative and forwarding validators use the cache;
live authority child bindings remain excluded because their generation changes
inside one setup. CD/unchecked resolvers never attach it.

The vendored adapter admits only complete locally authenticated, positive,
correlated, same-owner/class DS or DNSKEY answers with a current authenticated
covering signature. It excludes denials, aliases, failures, truncated data,
unverified signatures and oversized answers. Entry and conservative parsed/wire
byte reservations are enforced before publication; expiry cleanup and FIFO
replacement keep metadata bounded. Reuse ages TTLs and rechecks every retained
signature's absolute inception and expiry. The exact immutable anchor object
and validation policy must match, even if a caller accidentally attaches an
incompatible cache. Trust/configuration changes allocate a fresh cache. There
is no persistent trust assertion and no cryptographic algorithm change.

[Signed regressions](../../crates/tdns-resolver/tests/validation_reuse.rs) exercise
real Ed25519 signatures and counted synthetic peers. Six cases cover positive
DS/DNSKEY sharing, zero TTL/budgets, view/policy/trust isolation, expiry,
eviction, signature expiry and native UDP ECS/CD separation. The physical case
runs with reuse disabled and enabled on identical signed data, using separate
views and source prefixes. These counts establish work reuse for the declared
schedule, without a speed claim or a verdict on the historical 32-versus-nine
observation. Existing PQ policy and denial regressions remain separate gates.

The signature-expiry test initially required a bogus verdict at the exact
expiration second. Diagnostics showed that the existing validator accepts that
second with TTL zero, while reuse correctly refetched and retained zero bytes.
The corrected cache regression checks refetch, zero lifetime for any still-secure
record and no retention; the failed diagnostic is preserved privately. No
validator rule was changed to satisfy the test. Excluded hickory-net tests
cannot be selected with workspace `cargo test -p`; direct signed tests exercise
the actual dependency through the project's normal locked test build.

[RFC 8198 review](RFC8198-REVIEW.md) is assigned to George Dietrichsbruckner
(MacArthur). The review disposition has not been supplied; aggressive denial
synthesis remains unimplemented pending the requested independent review.

## Audit correction: received validation lifetimes

The separate model audit of `07365661` identified that the existing proof-cache
output clamped newly received DNSKEY TTLs, but could enlarge DS TTLs when a
validation result was reused. The focused signed regression failed on the
pre-correction code: a fresh zero DS TTL became positive. Private failing and
corrected logs are retained. The correction caps every successful RRset by its
new data TTL, selected RRSIG TTL, current signature lifetime and the remaining
monotonic validation-proof lifetime. Zero data or selected-signature TTL cannot
be admitted to authenticated reuse. The initial eight validation-reuse tests covered the
original six schedules plus this paired data/signature control and proof aging.
The model audit remains separate from George's review and from reference
compatibility approval.

The [paired lifetime replay](denial-corpus-647fc959/README.md) exposed
a separate storage error. The initial selected signature TTL limited the
reply but could leave a longer-lived validation verdict. At `647fc959`,
the validator applies the cap before storage, rejects zero lifetime even
with a positive cache minimum and rechecks the signature window on every
hit. Three new signed regressions failed on the previous runtime. All 11
reuse tests now pass with fixture roots enabled.

## Ordinary denial corrections after the RFC 8198 audit

The [static audit](RFC8198-INDEPENDENT-AUDIT.md) examined `07365661`.
The [correction record](RFC8198-IMPLEMENTATION-CORRECTIONS.md) tracks the
ordinary validation fixes for F1–F4 and F6–F8. At `bb03ab7b`, 17 denial
tests passed across 53 signed configurations. The [daemon replay](denial-corpus-608c18b5/README.md)
later exercised 59 of 97 corpus IDs. Direct RRSIG refusals and two timeout
profiles limit what the client replies establish about validation.

The [pinned replay](signed-original-90402015/README.md) compared all
322 ordinary client replies and counted DNSKEY and fallback requests.
The [co-hosted lifetime controls](signed-original-90402015/README.md#ttl-and-signature-boundaries)
confirmed the reporting-on results in 72 additional Rust processes.
The [signed alias and MX comparisons](signed-original-90402015/README.md#outages-and-signed-answer-shapes)
separate stale eligibility from signature expiry.

F5 remains open. Aggressive proof admission and synthesis remain disabled
pending George Dietrichsbruckner’s review of proof ownership, lifetime
and scope. The [adjudication queue](COMPATIBILITY-ADJUDICATION.md#ordinary-dnssec-denial-validation)
tracks the remaining comparisons and integrated checks.

## Implemented S05-C forwarding controls

`--forwarder-adaptive-health JSON_PATH` enables explicit-forwarder scheduling
and requires `--forwarding-config`. It replaces the existing `--forwarder-health`
option; the old passive profile keeps its previous defaults. JSON is limited
to 4 KiB, rejects unknown fields and accepts the following bounded settings:

| Setting | Default | Bounds |
| --- | --- | --- |
| `hedge_min_ms`, `hedge_initial_ms`, `hedge_max_ms` | 5, 50, 250 | 1 through 1000, in that order |
| `retry_min_ms`, `retry_max_ms` | 1000, 30000 | 1 through 300000, in that order |
| `failure_threshold` | 3 | 1 through 16 |
| `max_recovery_probes` | 2 | 1 through 64 |
| `history_secs` | 300 | 1 through 3600 |

A configuration retains at most 1024 endpoint histories keyed by the existing
view/route/generation/protocol/TLS identity; its source configuration is immutable.
Successful exchanges update a bounded latency estimate with weight 1/8 for the
new sample. Faster known endpoints start first, with delayed alternatives kept
inside configured hedge bounds and caller deadlines. A cancelled racing loser
supplies only a latency lower bound, never a fabricated timeout. Genuine I/O
failures/timeouts arm bounded exponential retry delays.

Recovery uses existing client work, with one lease per impaired endpoint and a
configuration-wide recovery cap. It creates no timer-generated DNS traffic.
Cancellation releases the lease while preserving retry spacing. Success clears
failure state. Ordinary worker, waiter, sharing and cache bounds remain active.
Native targets still configure one upstream per route; this adaptive racing
profile applies to the explicit multi-target forwarding path.

Seven resolver health unit cases and six controlled physical-peer/configuration
cases pass at [`0b2a9628`](adaptive-health-regressions-0b2a9628.json). The latter
prove delayed failover, foreground answers from a preferred peer, no early
recovery send, held-probe limits, cancellation lease release and preserved retry
spacing. A real daemon starts with
the JSON profile, answers through it and rejects invalid/conflicting settings.
On `89345a58`, the locked offline MSRV reruns passed the same six physical-peer
tests and seven resolver health tests. The captured report remains bound to
`0b2a9628`; its runtime trees and source inputs are unchanged at the rerun.
The cumulative resolver library run passed 132 tests with one existing ignored
profiling case; Clippy on resolver/daemon all targets passed with `-D warnings`.
The first default-feature Clippy attempt rejected a literal-None unwrap in the
new trust-anchor setup; the corrected feature branches pass. Failed logs remain
retained. These observations confer no comparative timing or MC/DC credit.

At [`46a36532`](adaptive-health-regressions-46a36532.json), six controlled-peer
cases and eight resolver health cases pass under Rust 1.99.1. The added
`S05-FAILURE-001` regression fixes an endpoint state inconsistency: failure
history could expire before a longer exponential retry deadline, so selection
treated the route as healthy while recovery admission still rejected its first
request. `Adaptive::reserve` now clears expired history before checking retry
eligibility. This remains candidate-only evidence. Pinned-original behavior,
matched-load sends/recovery/tail latency, structural coverage and independent
review remain open.

## S05-C · Forwarding generation reload
[`cd22bae4` reload implementation and evidence](forwarding-reload-cd22bae4/README.md)
adds SIGHUP preparation and atomic dispatcher publication. Four historical
regressions cover overlapping 1,000-rule UDP updates under traffic, an
in-flight lookup across publication, authenticated DoT-to-UDP replacement and
first-peer creation. The current-source replay adds DoH/2 and DoQ route
replacement regressions; those encrypted replacements are candidate-only.
Malformed, oversized and unsupported validating updates preserve the currently
published generation. The 12-trial loopback diagnostic records 38,448 successful
query samples, per-process RSS and all 12 publication latencies; it establishes
no performance margin or Q042 target-host result. Pinned-original encrypted
reload comparison, actual forwarder DNSSEC validation, native authority
integration, compiled condition pairs and independent review remain open.

### Configured peers at publication

The local candidate on dev `442bfc40` [prepares configured peers](../../crates/tdnsd/src/forwarding.rs)
for each dispatcher at startup and SIGHUP. Repeated rules still count every
target toward the per-route cap. They share the prepared peer, cache, work
limits and transport pools. [Selection](../../crates/tdnsd/src/dns.rs)
borrows a single peer and preserves configured order for races. View, rule
and generation remain part of the namespace. Connection settings are checked
against the [serving registry](../../crates/tdns-transport/src/connection_pool.rs)
without registering or evicting endpoints. Checkout still enforces the limits.

For `S05-MULTI-CAP-003` and `S03-POOL-LIFECYCLE-001`, the
[reload regression](../../crates/tdnsd/tests/forwarding_reload.rs) first
observed publication of a DoT policy conflicting with a registered endpoint.
The candidate rejects the reload and answers from the original generation
with no extra peer exchange. Locked offline Rust 1.99.1 passed eight reload,
134 forwarding configuration and ten daemon connection pool tests. Local
logs are in `.reference/snapshots-peers/peers-before.log` and
`.reference/snapshots-peers/daemon-suite.log`. These project-specific
lifecycle checks leave Q033, campaign requalification and MC/DC review open.
