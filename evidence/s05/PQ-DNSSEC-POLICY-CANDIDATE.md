# Explicit advertised-PQ validation policy

Case **S05-PQ-DNSSEC-002**, Q044. This candidate implements an opt-in local
policy separately from trust-anchor configuration and ordinary DNSSEC rules.
Default any-valid validation remains unchanged. There is no pinned C#
observation of this opt-in policy. Earlier BIND route observations establish
the ordinary classical fallback result, not a reference requirement for the
new policy.

## Behavior

Set `"require_pq_dnssec": true` on a native `--resolver-config` view. Every
default, conditional and named route in that view must have `"validate": true`;
nonvalidating routes reject configuration. Iterative routes, ECS variants
and locally anchored child routes carry the same policy.

An authenticated parent DS advertising algorithm **18 or 19** with a supported
digest requires a valid PQ DNSKEY authentication path and PQ signatures on
the data validated through that key set. A matching explicit PQ trust anchor
also starts a PQ requirement. Classical trust anchors and classical-only DS
sets retain ordinary behavior. An unauthenticated extra RRSIG, unsupported
algorithm 16/17, or an unsupported DS digest does not activate the policy.
The policy does not claim that ancestors above the triggering delegation
use PQ signatures.

Missing or invalid required PQ signatures cannot fall back to a valid
classical signature. Normal checked queries return SERVFAIL/EDE 6 for those
failures. As with ordinary DNSSEC, a client explicitly setting CD may request
unchecked data; it receives no AD assertion for a failed validation. This
option is separate from TLS hybrid key exchange.

The validation cache includes the selected policy in its key. A permissive
handle cloned into a strict handle therefore cannot reuse a permissive proof.
Native route indices independently partition answer caches and shared work
between views. The local child binding also refuses a classical anchor when
its trusted local parent's DS set advertises a usable PQ algorithm.

## Implementation and evidence

- `vendor/hickory-net/src/dnssec/mod.rs` enforces authenticated DS and explicit
  anchor requirements during DNSKEY and data validation, including signed
  denial RRsets. Its tests exercise classical-only and unsupported controls,
  a nonbinding extra PQ RRSIG, mixed DS, shared-cache policy changes, and
  independent BIND/MTL wire fixtures under both policies.
- `vendor/hickory-resolver` exposes the policy through forwarding and recursor
  builders; [package provenance](../../vendor/hickory-resolver/PATCHES.md)
  identifies the narrow local changes.
- `crates/tdns-resolver/src/config.rs` propagates view policy and rejects
  inconsistent route settings. The backend preserves it across ECS variants
  and transport fallback.
- `tools/resolver-spike/src/validation_trials/pq.rs` tests dual classical/PQ
  chains for 18 and 19, missing/corrupt PQ signatures, both-invalid controls,
  PQ-only DS and classical-only DS.
- `crates/tdnsd/tests/resolver_ecs_validation/pq_policy.rs` defines an isolated
  two-view daemon replay with default and conditional routes, warm-cache
  separation and explicit CD controls. A committed-source run is still needed.

The first focused run returned Secure where the selected policy required
Bogus for a signed mixed DS set advertising algorithm 18. The failure is
retained at `.reference/q044-pq-policy-before.log`; the corrected policy and
cache test passes. The standalone DNSSEC suite passes **44 tests**, including
the independent BIND and MTL wire checks. Additional workspace, daemon,
source-bound operational and release evidence is pending.

Independent review, mixed-zone CNAME and denial policy transitions, live
external strict-policy interoperability, parent-DS rollover, resource costs,
compiled MC/DC mapping and integrated acceptance remain open. No signing,
production PQ readiness or S05/S06 acceptance is claimed by this candidate.

## Iterative peer transport correction

The first daemon run at `1d1e804` reached the algorithm-18 iterative case and
returned SERVFAIL under the ordinary policy. The controlled authority sent
a truncated PQ answer but its iterative mode listened only on UDP. The
forwarded mode already offered TCP. The failed run and peer trace remain
under `.reference/q044-pq-policy-runs/run-3653566-1797824865782281395` and
`.reference/q044-pq-policy-native-fixture-before.log`.

The synthetic peer now accepts TCP at the root and all three child
authorities, preserving the selected listener for UDP and TCP observations.
No daemon runtime behavior or frozen original result changes in this harness
correction. The source-bound policy replay will cover default, conditional
and iterative routes. Storage exhaustion interrupted two builds separately;
their logs remain in `.reference/*-no-space.log`. Only rebuildable incremental
compiler caches were removed, retaining raw observations and fixtures.
