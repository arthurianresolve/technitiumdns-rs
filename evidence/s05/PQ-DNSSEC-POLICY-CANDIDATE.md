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
  two-view daemon replay with default, conditional and iterative routes, plus
  native DoT and conditional DoT routes requiring hybrid TLS. The encrypted
  routes exercise capped outbound ECS, response scope, warm-cache separation
  and explicit CD controls.

The first focused run returned Secure where the selected policy required
Bogus for a signed mixed DS set advertising algorithm 18. The failure is
retained at `.reference/q044-pq-policy-before.log`; the corrected policy and
cache test passes. The standalone DNSSEC suite passes **44 tests**, including
the independent BIND and MTL wire checks. Three focused resolver-probe tests
also pass, including algorithm-18/19 dual chains and explicit trust anchors.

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
correction. The source-bound policy replay covers default, conditional and
iterative routes. Storage exhaustion interrupted two builds separately;
their logs remain in `.reference/*-no-space.log`. Only rebuildable incremental
compiler caches were removed, retaining raw observations and fixtures.

## Source-bound daemon replay

At `497990e9132e636b27b4ada4f81919611168bb76`, two fresh isolated processes
passed **33 scenarios each**: eleven workloads across default forwarding,
conditional forwarding and iteration. Their typed summaries are identical.
The [policy record](pq-dnssec-policy-497990e.json) retains both manifests,
binary identities, locked toolchain, complete runtime trees and the corrected
synthetic peer tree and lockfile. Test processes were 3677753 and 3680602.

The workloads cover valid classical, algorithm-18 and algorithm-19 chains;
valid dual signatures; individually corrupt classical or PQ signatures;
both-invalid signatures; valid and invalid PQ-only DS paths; and mixed DS
sets advertising algorithms 18 or 19 without a valid matching PQ key path.
Cold and warm ordinary/strict views produce the declared results independently.
The test asserts no additional warm peer work; the typed summary records
the positive cold peer count, not separate warm-count measurements. Failed
strict validation yields SERVFAIL/EDE 6, while explicit CD returns unchecked
data without AD. This matrix does not include mixed-zone aliases or rollover.

The [default DNSSEC record at `497990e`](pq-dnssec-mtl-497990e.json) is
historical. A [current-source replay](pq-dnssec-mtl-cd5aa23.json) also passed
**42 workloads twice** at `cd5aa23`; both summaries match, and every case
outcome equals the earlier records. Earlier reference expectations were not
regenerated.
The new [offline policy comparator](../../tools/reference/compare_pq_policy.py)
uses fixed expectations from the policy and fixture inputs. Its tests cover a
valid report and changes to outcomes, route membership, hybrid TLS and ECS
observations, warm policy separation, CD, the peer observer, run independence,
isolation and peer source.

The `1d1e804` runtime captures remain historical. Fresh [TTL-zero denial]
(resolver-ecs-zero-denial-native-current-cd5aa23/comparison.json),
[EDNS timeout-fallback](resolver-timeout-fallback-native-current-cd5aa23/comparison.json)
and [late-plain cache](resolver-plain-late-cache-current-cd5aa23.json) records
are now source-bound to `cd5aa23`. The offline verifier binds each record to
its respective committed runtime snapshot, including all three Hickory
vendors.

## Hybrid DoT and ECS policy replay

At `cd5aa234382f98e50b418ce51c82af1401e42964`, two isolated source-bound runs
passed **55 scenarios each**: eleven policy workloads over default forwarding,
conditional forwarding, iteration, native DoT and conditional DoT. Their typed
summaries are identical. Both DoT routes start `tdnsd` with
`--tls-require-hybrid`; the isolated peer uses a generated certificate and
the policy route validates its name.

The DoT client requests carried ECS to the synthetic peer with source prefix
`/24`, matching the configured cap. The peer returned ECS with `/24` scope,
and the client observed its original `/32` source with that returned scope.
The replay checks this for valid, bogus and CD responses. It also checks that
the default and strict policy views remain isolated on warm cache hits and
that those hits add no peer queries. Plain DNS routes reject unexpected ECS.
The [source-bound record](pq-dnssec-policy-cd5aa23.json) retains both run
manifests, executable digests, the locked Rust 1.99.1 toolchain, route data,
complete runtime source and synthetic peer source.

This adds candidate coverage for native encrypted transport; it does not
provide pinned C# policy observations, mixed-zone or rollover coverage,
independent review, live external interoperability, S10 signing or S15
production qualification. The policy remains a candidate and Q044 remains
open.

## Ancestor-signature boundary follow-up

The working tree based on `0438c84` now checks authenticated DS RRsets at
each suffix between a data owner and its RRSIG signer. The ancillary DS query
uses ordinary DNSSEC validation to avoid recursive strict-policy checks.
This detects a PQ DS even when an ancestor's otherwise valid classical
signature appears below the delegation, without trusting unsigned NS data as
a discovery hint. Parent-side DS and delegation NS records remain evaluated
against the parent signer; a child's PQ DS does not require the parent to sign
those records with the child's key. Explicit PQ trust anchors apply the same
boundary rule.

Focused Hickory adapter regressions cover ancestor-signed data below
authenticated algorithm-18 and algorithm-19 DS records and named PQ anchors,
the classical no-PQ case, and parent-signed delegation NS/DS records for both
PQ algorithms. The locked standalone
Hickory network suite passes **88 tests**, including all 15 DNSSEC handle
tests; the `tdns-resolver` suite passes **104 unit tests** and its integration
tests. The 55-scenario daemon replay above is bound to `cd5aa23` and predates
this working-tree change. The ignored source-bound daemon replay requires a
committed candidate; route-level mixed-zone replay, rollover, independent
review and Q044 acceptance therefore remain open.

## Verification and retained limits

Locked Rust 1.99.1 workspace build and tests pass: **955 passed, 0 failed,
14 ignored**. Workspace and standalone Hickory network Clippy pass with
warnings denied. The ignored PQ daemon tests were executed separately as
described above. The full isolated service replay passes, including all eight
original stale scenarios, encrypted routing and iterative source binding.
The offline verifier passes **241 comparator tests** and retains **71 pending
deviations / 70 engineering dispositions**. DNSCrypt has a separate
[release source refresh](../dnscrypt/SOURCE-REFRESH-1D1E804.md).

The [Resolver trial workflow](../../.github/workflows/resolver-spike.yml) now
executes both PQ daemon suites twice in isolated namespaces and reruns on
changes to any Hickory vendor. The same test selection passed twice locally
using unprivileged user/network namespaces; the CI `sudo` wrapper is not
available without a password on this host. Raw captures, synthetic private
keys and build logs stay under `.reference/`. These candidate results do not supply the missing pinned
C# policy observation, independent approval, MC/DC, live fork interoperability,
S10 signing or S15 production qualification.
