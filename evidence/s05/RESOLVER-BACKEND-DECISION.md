# S05 resolver backend decision

**Engineering selection, 16 December 2026:** use project-owned iterative and
forwarding orchestration above vetted Hickory wire, network and validation
primitives. Do not use the stock Hickory `Recursor` or `Resolver` as the
production cache, work registry or final client-response policy. This is the
S05 implementation direction; it is not S05 acceptance or an independent
review of every compatibility difference.

The [pinned resolver spike](RESOLVER-SPIKE.md) compared Hickory 0.26.4 and a
mock through the same controlled peers. Per-view resolver instances, a bound
connection provider and a project-owned worker registry demonstrated routing,
source selection, bounded sharing and cancellation at the adapter boundary.
Those observations support reusing Hickory's lower-level primitives.

The stock resolver boundary does not expose all state required by the pinned
original behavior. The [forwarded outcome trial](RESOLVER-SPIKE.md#forwarded-outcome-and-diagnostic-preservation)
observed EDE loss on a warm positive hit and typed negative/failure errors
without the upstream EDE or AD metadata. The [paired validation trial](RESOLVER-VALIDATION.md#matched-udp-forwarding-adapter-trial)
observed a typed bogus error without the original's distinct EDE 6 and 9,
and a new upstream A request on a warm bogus failure where the original
served a cached failure. The [iterative validation trial](RESOLVER-SPIKE.md#iterative-dnssec-validation)
had to reject `Proof::Bogus` in the adapter because the raw Recursor returned
the bogus A record. Preserving these diagnostics and cache decisions inside
stock Hickory would require invasive changes to its pool, response cache and
validation path across updates. A project-owned orchestration boundary keeps
these decisions explicit and testable while avoiding a long-lived deep fork.

The first production piece is [`tdns-cache`](../../crates/tdns-cache/src/lib.rs).
It owns a bounded positive-answer ECS cache keyed by a canonical question
tuple supplied by the future resolver and by private policy, route and
validation generations. It enforces the Q034 admission, selection and
provenance rules documented in [the ECS review](ECS-CACHE-REVIEW.md). The
existing `tdns-engine::ecs_cache` path remains a re-export for the frozen
differential tests. The [typed ECS wire boundary](../../crates/tdns-wire/src/datagram.rs)
validates canonical client prefixes and preserves public response-scope
provenance. The [explicit peer forwarder](../../crates/tdns-resolver/src/lib.rs)
uses that boundary and cache, and shares bounded unsigned A work across
caller deadlines. The daemon enables a default UDP path with `--upstream-udp`
and native UDP/TCP/DoT/HTTPS routes with `--forwarding-config`;
its [process tests](DAEMON-FORWARDING.md) cover cold/warm packets, TC fallback,
cross-transport sharing, a sole TCP disconnect and two private forwarding
views. [Pinned outbound HTTPS captures](RESOLVER-DOH.md) now cover HTTP/2,
HTTP/1.1 fallback, HTTP Age and certificate-name failure. The candidate
replays both successful versions and accounts for Age before cache admission.
It returns a fixed EDE 23 for a rejected TLS certificate, an intentional
diagnostic difference from the pinned EDE 0 and 13 recorded as
`S05-TLS-CERT-EDE` in the
[compatibility deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
The [pinned DoT capture](RESOLVER-DOT.md) and daemon replay observe the same
certificate difference; broader transport behavior remains open. Per-forwarder
validation has a [bounded lower-level UDP adapter](RESOLVER-VALIDATION.md#first-production-validation-boundary)
with four signed-chain proof outcomes and five matched EDNS positive
client replies across DO modes, but its daemon route, bogus/no-EDNS client shaping and failure
cache remain unimplemented. Multi-target stale mode and AdGuard
upstream files remain unimplemented. The cache now admits narrow
SOA-backed unsigned negative answers and opt-in unsigned stale responses;
failure caching and signed stale outcomes remain open.

The [pinned same-priority multi-target reference](RESOLVER-MULTI-TARGET.md)
measures concurrent dispatch, first-success selection, a failed peer
followed by a successful peer and an ordered all-failure EDE response. The
native candidate now runs up to 64 peers
concurrently, cancels unfinished peers after the first successful result and
allows only the winner to publish a cache entry. A fresh-daemon replay checks
the four pinned schedules, and a simultaneous-response stress test checks
cache ownership. The candidate now shares one route-wide worker among exact
unsigned A requests while retaining peer work after the first caller leaves;
its synthetic tests cover worker survival, target-set isolation and timeout
classification. A daemon packet replay confirms a later client receives the
held answer after the first timed out, followed by a warm zero-peer read.
The [pinned two-client multi-target capture](RESOLVER-MULTI-TARGET-SHARING.md)
now matches same-address sharing and different-private-view separation in the
daemon replay. Other multi-client schedules and multi-target stale mode remain
open, so S05 has no acceptance credit for those paths.

The shared work boundary now reserves 50 queued positions per active slot,
separate from caller waiter permits; the
[Q025 trial](RESOLVER-ADMISSION.md#rust-candidate-work-admission) checks the
one-worker queue shape. The dispatcher has a distinct drop outcome for
capacity refusal. The [combined daemon run](RESOLVER-ADMISSION.md#rust-candidate-work-admission)
now checks one-second UDP/TCP waiters, a 50-key queue, a 1,300 ms overflow
window and retry through the DNS listener. Internal daemon queue occupancy,
local authority and memory parity remain open. The
[cross-view daemon trials](RESOLVER-VIEW-ADMISSION.md#production-daemon-cross-view-replay)
also check both directions at this boundary, with independent peer packet
attribution and recovery after the excluded view retries. They do not expose
the original app's route trace or the daemon's internal queue count.
The [Q031 daemon source trial](RESOLVER-DAEMON-EGRESS.md) now checks an
operator-selected IPv4 or IPv6 source through each available resolver
transport on isolated non-loopback peers. Runtime source changes, socket
reuse and the S09 settings API rerun remain open.
The [Q034 daemon ECS trial](ECS-CACHE-REVIEW.md#daemon-exact-source-packet-path)
uses the original `/32` source maximum and frozen client inputs to observe the
intentional exact-source cache difference on routed DNS packets. Broader
matched ECS schedules and independent deviation review remain open.
The current entry
charge includes query and response wire sizes, the retained answer structure,
fixed cache-key and scoped-entry structures, and the name bytes. Hash-table capacity, heap
allocation overhead and actual resident memory remain unmeasured.

Open gates remain Q010, Q025–Q027, Q031, Q033 and Q034 through the integrated
Rust resolver. Client response shaping for AD/CD/EDE, DNSSEC reason retention,
local authority interaction, source binding after runtime settings changes, actual socket
reuse, upstream ECS echo validation and memory/work limits need controlled
end-to-end runs. The separate Q022 per-feed timestamp observation remains
open. Do not mark S05 accepted from this backend selection.
