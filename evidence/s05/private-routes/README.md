# Private-source ECS across native resolver routes

Two runs of the stock daemon and two runs of a disposable observer each exercised 92 route/source
cases for `S05-ECS-001` on VM108. The daemon runtime matches `68700e9`.
Each case started a fresh daemon and signing peer in an isolated loopback
network namespace. The stock fixture-root daemon and locked peer have the same
identities as the [integrated policy evidence](../pq-dnssec-policy-68700e9.json).
The observer adds the [development cache overlay](../cache-state/README.md).

[Stock A](stock-a.json) · [Stock B](stock-b.json) ·
[Observer A](observer-a.json) · [Observer B](observer-b.json)

## Workload and observations

The route matrix covers default UDP, conditional UDP, conditional DoT,
conditional DoH/2, native DoT forwarding zones and native DoH/2 forwarding
zones. Each runs with validation off and on. IPv6 clients use a live
dual-stack DNS listener.

Each route/configuration tests inferred private IPv4, explicit private IPv4,
inferred TEST-NET, inferred benchmarking addresses, inferred IPv6 ULA and
explicit IPv6 ULA. A first source makes a cold request and a second source
reads the same answer warm. Private explicit prefixes are echoed with public
scope zero. None of these private cases disclosed ECS upstream. Each warm
read made zero additional peer queries. Cold validation used eight peer
queries, while the nonvalidating route used one. All replies contained the
expected A and algorithm-15 RRSIG, with AD matching the route's validation.

Public IPv4 controls on every route demonstrate that the peer observer
detects requested ECS. The encrypted peer also supplies public IPv6 controls.
The pinned UDP signing peer supports public IPv4 ECS only. Its rejected
public-IPv6 attempt was excluded. Private IPv6 cases run on every route.
The [separate UDP IPv6-cap replay](../cache-state/ecs_v6_cap.json) provides
the unsigned public IPv6 control.

The privacy schedules verified 736 client replies in 368 fresh daemons.
The observer pair adds 432 cache snapshots. Every private case published
one unscoped answer and selected that same entry warm. Public controls
published scoped entries. Validation state, signature requirements, scope
indexing, byte accounting and process identities passed the offline checks.

## Provenance and controls

Each report binds the runtime, collector, peer and daemon binaries. The
observer reports bind the exact source overlay. The export records the
raw-report digest and normalization source. DNS IDs and fresh signing keys
vary by process. The normalized packet summary retains question, response
correlation, answer, signature algorithm, ECS and DO assertions. Raw packets
and temporary credentials stay in ignored local capture directories.

The checks reject a missing peer observer, disclosed private source, silent
public control, changed client scope, missing cache publication and wrong
TLS name. This is functional evidence. It does not measure throughput or
grant structural coverage or independent compatibility approval.

## Reproduction

Build the locked fixture-root daemon and development peer with Rust 1.99.1.
Run the [collector](../../../tools/reference/replay_private_ecs_routes.py)
twice per binary in fresh user/network namespaces with loopback enabled.
Set `TDNS_PRIVATE_PARENT_NETNS` to the parent namespace. For the observer,
set `TDNS_SYNTHETIC_CACHE_OBSERVATIONS` to a new file and supply the disposable
source checkout with `--observer-source`.

Export with [the normalizer](../../../tools/reference/export_private_ecs_routes.py),
then run the [offline verifier](../../../tools/reference/verify_private_ecs_routes.py).
Broader special-use address classes, signed scoped denials and the remaining
Q043 combinations remain open.
