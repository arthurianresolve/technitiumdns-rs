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
| S05-A / P0 | Resolver observability | S03 exposes bounded transport/client snapshots. Add bounded resolver cache, stale, sharing, admission, refresh and upstream-work counters, with explicit event definitions and no client-controlled labels. | Implementation pending |
| S05-A / P0 | Foreground capacity protection | Native prefetch currently shares the full worker budget. Add configurable foreground reservation and independent prefetch/refresh limits, keeping sharing, cancellation and ownership intact. | Implementation pending |
| S05-B / P0 | DNSSEC validation reuse | The explicit validating adapter already has a bounded delegation cache. Trace the native validation path and add eligible delegation/DNSKEY reuse with trust, policy, lifetime and view isolation. | Native-path evaluation and implementation pending |
| S05-C / P1 | Adaptive upstream selection | Passive health currently uses fixed 50-ms hedging and a ten-second recovery window. Add latency estimates, bounded recovery and configurable retries, retaining protocol/source/view identity. | Implementation pending |
| S05-C / P1 | Independent stale-response TTL | The explicit-peer `StalePolicy` already separates reply TTL and retry delay. Add the equivalent native control, preserving authenticated-data lifetime enforcement. | Native implementation pending |
| S05-D / P1 | RFC 8198 denial reuse | Prepare a bounded NSEC/NSEC3 proof-cache design, isolated proof corpus and failure cases. The requested independent DNSSEC review precedes implementation/integration. | Independent review prerequisite open |
| S05-E / P2 | Indexed ECS cache selection | Preserve exact-source fallback, scope-zero distinctions, expiry/accounting and per-view isolation. Compare a prefix-index candidate against the current scanner in representative daemon workloads. | Measurement required before adoption |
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
