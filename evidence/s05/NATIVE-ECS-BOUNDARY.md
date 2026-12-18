# Native resolver ECS boundary

**Candidate-only diagnostic, S05-ECS-001 / Q043.** The opt-in
`--resolver-config` service currently treats client ECS as unused input. Its
[`Key`](../../crates/tdns-resolver/src/native.rs) contains the DNS question,
route, generation and checking mode, with no ECS field. The
[`Provider`](../../crates/tdns-resolver/src/backend.rs) creates outbound
requests without copying client ECS. The [reply renderer](../../crates/tdns-resolver/src/reply.rs)
adds EDNS but does not add an ECS option. Hickory's final response cache is
disabled for these routes; the project pool owns the global cached answer.
This is a distinct production path from the explicit-peer scoped cache.

The [controlled daemon probe](../../tools/reference/probe_native_ecs.py)
sends two A queries for the same name through the native UDP-forwarding view,
with client ECS `198.51.100.0/24` and `198.51.101.0/24`. The peer returns one
synthetic A answer without ECS. Two independent daemon processes produced
byte-identical JSON, SHA-256
`edcbeced42080457c47c1e74ae2a51d3399bbbecf9f018f0df68cafe3a546b6b`.
The [record](native-ecs-boundary-candidate.json) reports one peer query with
an empty OPT body, one warm reply with no second peer query during the 50 ms
window, the same A in both replies, and no response ECS option. The daemon
binary SHA-256 was
`43d9d9e49b46f2a5976dbcbce7e8405eb7dfaf273b761409a215d25eecdf0796`;
its Rust production source was unchanged from the earlier integrated rerun.
This probe measures the current candidate only. It is not a pinned-original
comparison, an acceptance result or an assertion that the native path has
scope-aware ECS caching.

[RFC 7871 §11.3](https://www.rfc-editor.org/rfc/rfc7871.html#section-11.3)
recommends disabling ECS in default configurations because of cache pressure.
The native path's global answer is therefore a defensible disabled-ECS
behavior for this controlled peer. If native ECS is enabled later, its
request, cache and response semantics need their own scoped implementation:
bounded source prefixes and privacy, per-query outbound ECS, validated echo,
longest eligible scope within the view and route, exact-source fallback,
negative and failure isolation, stale selection, and public response ECS.
The UDP, TCP, encrypted and iterative modes need separate evidence. The
current Q043 replay set covers the explicit-peer path and cannot establish
those native-mode properties. Keep Q043 and integrated S05 review open.

The first exploratory packet used a trailing-dot name with the old synthetic
question encoder and received FORMERR before reaching the peer. The encoder
correction in `cf7fce6` and its regression test remove that harness error;
the result above uses a valid question and observes the controlled first peer
request. Raw packets and temporary resolver configuration remain outside Git.

```sh
cargo +1.99.1 build --locked --offline -p tdnsd
for pass in a b; do
  python3 -Bu tools/reference/probe_native_ecs.py target/debug/tdnsd \
    > ".reference/native-ecs-$pass.json"
done
diff -u .reference/native-ecs-a.json .reference/native-ecs-b.json
sha256sum .reference/native-ecs-a.json
```
