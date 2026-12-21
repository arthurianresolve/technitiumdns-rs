# Capped ECS over DNS-over-TLS

For `S05-ECS-001` / Q043, two pinned-original processes and two Rust daemon
processes each forwarded one cold lookup and served the warm lookup from
cache. They differed on the ECS source prefix in the cold client reply and
the DNSSEC OK (DO) bit on the upstream query. The harness revision was
`e432bb2`. [Original capture](resolver-ecs-capped-dot-reference.json) ·
[Rust replay](resolver-ecs-capped-dot-rust.json)

A UDP client at `127.0.0.31` asked for the same A record twice. It sent
explicit ECS addresses `198.51.100.77/32` and `198.51.100.99/32` through a
nonvalidating DoT forwarder with a /24 cap. The TLS peer observed SNI
`localhost` and returned `192.0.2.41`, TTL 60, with scope /24. Both clients
received that A and TTL. Both peers remained quiet for 100 ms after the warm
reply. [Synthetic inputs](resolver-ecs-capped-dot-inputs.json)

| Observation | Pinned Technitium | technitiumdns-rs |
| --- | --- | --- |
| Cold upstream ECS | 198.51.100.0/24, scope 0 | Same |
| Cold upstream DO | Clear | Set |
| Cold client ECS | 198.51.100.0/24, scope 24 | 198.51.100.77/32, scope 24 |
| Warm client ECS | 198.51.100.99/32, scope 24 | Same |
| Peer requests, cold then warm | 1, 0 | 1, 0 |

A direct original cache lookup with the warm client's ECS returned the A
with source /32 and scope /24. The Rust replay observed warm reuse through
the client and TLS peer. It did not enumerate internal Rust cache metadata.

Keep the Rust cold reply behavior in `S05-NATIVE-DOT-ECS`. RFC 7871 requires
the ECS family, source prefix length and address in a response to match the
corresponding query. The /24 controls what the forwarder discloses upstream.
The original client supplied /32. Independent review of the deviation and the
upstream DO difference remains open. Native DoH with explicit ECS remains
gated separately. [RFC 7871 §7.2](https://www.rfc-editor.org/rfc/rfc7871#section-7.2)

## Reproduction

Run the original capture first. Its printed directory contains the normalized
`comparison.json`. The comparator checks both loaded assembly sets and
rejects five changed observations covering SNI, peer count, cached scope,
warm client ECS and the upstream prefix. The pre-existing unsolicited-ECS
TCP and DoT captures also reproduced their frozen reports byte for byte.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-capped-dot
cargo +1.99.1 build --locked --offline -p tdnsd
TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net) \
  unshare --user --map-root-user --net -- python3 -B tools/reference/replay_capped_dot_ecs.py \
  target/debug/tdnsd evidence/s05/resolver-ecs-capped-dot-reference.json
cargo +1.99.1 test --locked --offline -p tdnsd --test resolver_encrypted_ecs
python3 -B tools/reference/verify_evidence.py
```
