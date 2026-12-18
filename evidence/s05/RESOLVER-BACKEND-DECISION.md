# S05 resolver backend decision

**Reconciled on 17 December 2026.** The current daemon has two mutually
exclusive resolver entry paths. This record identifies their actual code
boundaries; it does not accept S05 or approve a compatibility deviation.

| Configuration | Production entry and ownership | Hickory role |
| --- | --- | --- |
| `--resolver-config` | [`tdns-resolver::native::Service`](../../crates/tdns-resolver/src/native.rs) selects views and routes. Its [pool](../../crates/tdns-resolver/src/pool.rs), [backend](../../crates/tdns-resolver/src/backend.rs) and [reply policy](../../crates/tdns-resolver/src/reply.rs) own admission, deadlines, cache and failure partitions, diagnostics, DNSSEC result handling and public replies. | Route-local Hickory 0.26.4 `Recursor` performs explicit-root iteration; `Resolver` handles configured upstreams. A [project-owned UDP connection](../../crates/tdns-resolver/src/backend/udp.rs) handles native forwarder packets and correlated TC to TCP fallback beneath `Resolver`; TCP, DoT and DoH retain their configured Hickory connection paths. The final response caches are disabled (`response_cache_size = 0`, `cache_size = 0`); bounded name-server and validation caches remain inside the recursor. |
| `--upstream-udp` or `--forwarding-config` | The [explicit-peer forwarder](../../crates/tdns-resolver/src/lib.rs) and [`tdns-cache`](../../crates/tdns-cache/src/lib.rs) own route selection, in-flight work, scoped answer storage, ECS admission and client re-binding. | Hickory supplies selected DNS types and network primitives; it is not the final answer-cache or worker registry. |

The [daemon configuration gate](../../crates/tdnsd/src/main.rs) rejects mixing
the native resolver/authority mode with the legacy resolver flags. Without
either resolver path, recursion stays disabled. The `fixture-roots` feature
and synthetic signing keys are limited to isolated verification builds.

The [client comparison](RESOLVER-CLIENTS.md) selected Hickory for
the tested iterative and upstream resolution. The later [incomplete-TC
comparison](RESOLVER-TCP-FALLBACK.md) required a project-owned UDP connection
under the native forwarder because Hickory discarded a correlated TC packet
whose claimed answer was incomplete. The client comparison also exposed loss of EDE and
negative-proof detail at the raw API boundary. Project-owned orchestration
preserves per-view policy, bounded shared work, validated authority records,
checked/unchecked isolation and final client-response policy. The
[signed-negative reference](NEGATIVE-PROOF-REVIEW.md) and its daemon replay
test this boundary directly. Replacing route-local Hickory iteration or
forking its validator requires a separate reviewed decision and paired
reference evidence.

The [explicit-peer cache review](CACHE-ADMISSION-REVIEW.md) and [ECS review](ECS-CACHE-REVIEW.md)
cover the other entry path. The [S05 functional review](EXIT.md) applies to
its stated commit and scope; later changes reopen integrated review. The
[integration rerun at `2f53de5`](INTEGRATION-2026-12-18-2F53DE5.md) covers this
backend reconciliation at a pinned candidate. Q043, peer-work differences,
independent deviation approval and S05/S06 integrated acceptance remain open.
No unmeasured performance or compatibility claim follows from this component
selection.

The [historical native ECS diagnostic](NATIVE-ECS-BOUNDARY.md) measured an
ECS-disabled UDP route that sent no ECS upstream or to clients and reused one
global result. The current native pool has its own opt-in scoped ECS path for
UDP/TCP forwarders and private-source controls. The [pinned private-source
reference](RESOLVER-ECS-PRIVATE.md) is a narrow original comparison; the full
native mode matrix, encrypted and iterative ECS routes, and independent
deviation review remain open. The explicit-peer selector has separate state
and evidence.
