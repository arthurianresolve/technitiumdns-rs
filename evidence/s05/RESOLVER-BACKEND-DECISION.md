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
is the next prerequisite for using the cache in a resolver; it validates
canonical client prefixes and preserves public response-scope provenance.
The [explicit UDP forwarder](../../crates/tdns-resolver/src/lib.rs) now calls this
cache and shapes replies through `tdns-wire`; a controlled-peer test also
passes its output through the production dispatcher. The daemon now enables
this path only with `--upstream-udp`; its [process test](DAEMON-FORWARDING.md)
checks a cold UDP ingress and a warm TCP ingress. Native Advanced Forwarding
routes are not connected. The cache does
not yet admit negative, failure or stale answers. Its byte
limit counts sizes supplied by the future resolver; actual retained-size
accounting still needs an integrated test.

Open gates remain Q010, Q025–Q027, Q031, Q033 and Q034 through the integrated
Rust resolver. Client response shaping for AD/CD/EDE, DNSSEC reason retention,
local authority interaction, source binding on each transport, actual socket
reuse, upstream ECS echo validation and memory/work limits need controlled
end-to-end runs. The separate Q022 per-feed timestamp observation remains
open. Do not mark S05 accepted from this backend selection.
