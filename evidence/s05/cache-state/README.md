# S05 cache and integrated resolver evidence

These observations address specific gaps in the [adjudication queue](../COMPATIBILITY-ADJUDICATION.md).
The historical runtime matched `68700e9`. See the [default-feature replay](../cache-default-608c18b5/README.md)
and [signed replay](../cache-signed-608c18b5/README.md) for `608c18b5`. Each report records its own
source revision, executable digest and comparison inputs. The historical stock daemon was
rebuilt with Rust 1.99.1 and the locked dependencies. Its SHA-256 was
`1f9c3e96e0fb8663fa920382af181653f7a478745c8cee52f4df1f7a752ccb4c`,
matching the earlier integrated build.

## Direct native cache observations

Each schedule ran twice on the stock daemon and twice on a disposable
instrumented daemon. Each run used a fresh loopback-only network namespace.
The existing replay validators checked replies and peer work against frozen
reference inputs and the documented intended differences. All four runs per
schedule agreed. The observer separately checked publication, selection,
scope indexing and reserved bytes. It collected bounded state while holding
the cache lock and wrote the observations after releasing it.

| Schedule | Direct observation | Report |
| --- | --- | --- |
| Explicit 0NET ECS | One unscoped publication and a warm read, with no disclosed prefix upstream | [0NET](explicit_0net.json) |
| Private and TEST-NET sources | Three unscoped publications and three matching warm selections per observer run | [Private sources](ecs_private.json) |
| Benchmarking sources | One unscoped publication served all three clients | [Shared answer](ecs_benchmark_source.json) |
| Benchmarking sources with distinct peer answers | Both later clients selected the first unscoped answer without peer work | [Distinct answers](ecs_benchmark_distinct.json) |
| IPv6 source cap | The cache retained source /64, upstream /56 and reported /128 separately | [IPv6 cap](ecs_v6_cap.json) |
| Atomic view publication | Both route entries remained present and each warm read selected its own entry across all three arrival schedules | [Views](view_atomic.json) |
| CNAME negative answer | Both negative modes retained one scoped answer with TTL 45 and selected it warm | [CNAME denial](cname_negative.json) |
| Late UDP replies | The correlated answers were published and selected warm without a failure entry | [UDP](udp_late.json) |
| Incomplete UDP TC | The TCP answer was published with TTL 60 and reused warm | [TC fallback](tc_incomplete.json) |
| Unscoped TTL-zero refresh | Publication counts changed from one entry to zero, then back to one after refetch | [Unscoped refresh](stale_zero_ttl.json) |
| Disjoint scoped TTL-zero refresh | The refreshed /24 was removed while the disjoint /24 remained selectable | [Disjoint scopes](ecs_stale_zero_ttl.json) |
| Changed CNAME at TTL zero | The old /16 disappeared before the corrected /24 was published | [Changed alias](stale_cname_scope.json) |
| Broad TTL-zero refresh | Both overlapping entries were removed, followed by separate fresh publications | [Broad refresh](stale_broad_fallback.json) |

The 13 schedules used 72 daemon processes and produced 108 cache snapshots.
Every snapshot reconciles entry count, scope index and reservation accounting.
Five controls per schedule reject missing observations, truncation and altered
entry, scope or byte counts. Additional tests reject missing publications,
selection from the wrong view, retained contradictory scopes and changed
peer-reported scope.

The CNAME observations concern the native pool's combined answer. They do
not establish separate cache objects for alias and terminal RRsets inside
the validating backend. Wider route, validation and source combinations
remain separate requirements.

## Literal UDP source-port reuse

The additional `S05-SHARING-002` trials narrowed the ephemeral port range to
two ports inside each isolated namespace. A completed transaction's port was
then observed on a new question with a different transaction ID. The peer
delivered either the actual old response or its three-byte and one-byte
prefixes while holding the current response.

All eight daemon processes kept the current lookup pending over the 100 ms
observation window. They then returned `192.0.2.2` and served it warm without
another peer query. The two observer runs recorded 14 cache snapshots with
no failure publication. The port reuse was directly observed.

[Stock A](udp-reuse-stock-a.json) · [Stock B](udp-reuse-stock-b.json) ·
[Observer A](udp-reuse-observer-a.json) · [Observer B](udp-reuse-observer-b.json)

## Historical malformed-packet regression

The [reconstructed comparison](malformed-regression.json) runs the original
regression test from `c473f38` against its parent `39f2dc5` and the corrected
source. Only the test file is overlaid on the parent. Both parent runs failed
the assertion that the lookup must remain pending for 50 ms. Both corrected
runs passed. The two revisions have distinct executable digests and separate
Cargo target directories.

An initial collector attempt reused an executable through a shared Cargo
target directory. Its expected-failure assertion rejected that attempt, which
is excluded. The collector now isolates build artifacts by source revision.
The original historical console log remains unavailable. This report supplies
a new source-bound failing and corrected pair.

## Signed resolution with local authority

The [first run](integrated-a.json) and [repeat](integrated-b.json) each used
47 fresh daemon processes. Every process first answered a local authoritative
A query. The same process then ran the signed resolver schedule.

Each pass covered 33 route/scenario combinations over iterative resolution,
conditional forwarding, DoT, DoH/2 and native encrypted forwarding zones.
Each combination checked cold, warm, CD, checked-after-CD and no-EDNS replies.
Ten stale schedules covered A, AAAA, early and late rejected refreshes,
configured retry intervals and signature expiry. Four supplementary cases
checked mixed algorithms, signed NODATA and invalid proofs.

Both passes checked 418 resolver replies and 94 authoritative controls in
total. Expired signatures were withheld while refresh was held. Existing
signature-retention and peer-work differences remain explicit. The
[later DO/signature capture](../do-signature/README.md) supplies the
original iterative DO field and matched encrypted observations. Signed
scoped denials, other RRset shapes and decision coverage remain open.

## EDE 0 in signed fixtures

The synthetic peer explicitly inserts option 15 with payload `[0, 0]` on
its terminal A reply. This encodes EDE 0 with empty text.
[Peer construction](../../../tools/resolver-spike/src/validation_trials.rs#L138) ·
[Original ECS observations](../resolver-validation-ecs-reference.json) ·
[Earlier provenance note](../RESOLVER-VALIDATION.md)

The original valid CD replies contain that peer diagnostic on the cold
read. The altered-signature case also contains the validator's EDE 6.
The frozen reports distinguish the two codes and retain the original
validation text. The Rust unchecked and checked reply behavior remains
subject to its individual compatibility decision. This trace establishes
the source of EDE 0 for these fixtures. Query-log and dashboard behavior
belong to S08 and were not observed here.

## Reproduction

Use the locked Rust 1.99.1 build and a separate target directory for the
observer. Apply [the overlay](../../../tools/reference/observe_s05_cache.py)
only in a disposable worktree. The collector takes both executable paths and
the instrumented checkout, preserving stock and observer identities.

```sh
python3 -B tools/reference/capture_s05_cache_evidence.py \
  --stock "$stock_binary" --observer "$observer_binary" \
  --observer-source "$observer_checkout" --output "$capture_directory"
python3 -B tools/reference/verify_s05_gap_evidence.py
```

The signed replay additionally uses the project-owned fixture-root daemon,
the locked development peer and OpenSSL. Run it in a fresh loopback-only
namespace. [Integrated replay](../../../tools/reference/replay_s05_integrated.py) ·
[UDP port reuse](../../../tools/reference/replay_udp_port_reuse.py)

These reports close only the assertions stated above. Independent deviation
decisions, the remaining functional matrix, structural coverage and operating
limits remain open.

## Reconstructed incomplete-TC regression

The [new source-bound pair](incomplete-tc-regression.json) overlays the exact
regression from `e3521b70` onto its parent `c473f38`, then runs both sources
with Rust 1.99.1 and separate locked Cargo targets. The original source fails
the one-second TCP-accept assertion twice; the corrected source passes twice.
The wrong-ID incomplete-TC control passes twice on both sources. Binary,
source-tree, test, lockfile and individual log digests are recorded. The
original unstaged console log remains unavailable, but this reconstructed
failing/corrected pair closes the exact regression's reproduction gap.
Internal native parse categorization and broader TCP/ECS schedules remain open.

## Explicit-peer oversized diagnostics

The separate [multi-target follow-up](../RESOLVER-MULTI-EDE-BOUND.md#direct-explicit-peer-cache-state)
uses the cache on the `--forwarding-config` path. Two stock and two observer
processes return the frozen bounded SERVFAIL. Eight direct snapshots measure
zero retained answer or invalid-response entries and bytes, and release of
the shared flight. This closes the `S05-MULTI-EDE-BOUND` direct-state gap;
its compatibility decision remains pending. It is separate from the 13
native schedules above.

Use separate Cargo target directories for stock and observer worktrees. A
clean source checkout alone does not establish which previously cached
artifact was linked. Require the recorded binary identities and actual
stock/observer controls before qualifying a capture.
