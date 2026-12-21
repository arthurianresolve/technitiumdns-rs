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
upstream DO difference remains open. [RFC 7871 §7.2](https://www.rfc-editor.org/rfc/rfc7871#section-7.2)

## Capped ECS over HTTP/2

Before `9f3b9e2`, the daemon exited before readiness with `native DNS-over-HTTPS
ECS is not yet verified`. Native HTTPS forwarders can now enable `ecs` with
the same prefix cap, response checks and scoped cache used by the DoT route.
Both transports reuse the parent route's TLS configuration for each capped
prefix. The default configuration still has ECS disabled.

Two pinned-original processes used the same DNS fixture over HTTP/2 POST
to `https://localhost/dns-query` on the synthetic peer's port. The cold and
warm client results, peer counts, upstream DO and direct warm cache lookup
matched the original DoT column above. Each run passed the HTTP observer
control and the comparator rejected five altered observations.
[Original HTTP/2 capture](resolver-ecs-capped-doh2-reference.json)

The Rust daemon regression checks both /32 clients, the actual /24 sent
upstream, the two returned client addresses and /24 scopes, A and TTL,
SNI, ALPN, HTTP authority, method, path and media types. It detects a
second request on the original HTTP/2 connection and watches the listener
for 100 ms for a new connection. The same schedule passed with required
hybrid TLS and with classical TLS under the default policy. Required mode
rejected a classical-only peer, a trusted wrong-name certificate and an
untrusted certificate before an application query. These are nonvalidating
IPv4 forwarding trials. Signed DoH ECS, IPv6 route comparison and direct
Rust cache enumeration remain open under Q043.
[Daemon regression](../../crates/tdnsd/tests/resolver_tls_policy.rs)

At `9f3b9e2`, the locked workspace passed 957 tests with 14 ignored.
The DNSCrypt-enabled resolver suite passed 176 tests, strict workspace
Clippy passed and the offline verifier passed 257 tests. The original
unsolicited-ECS HTTP/2 capture reproduced its frozen report byte for byte
after one attempt timed out during reference web server startup. The
capped DoT and concurrent fallback original replays retained their earlier
outcomes. On the same Rust runtime the [42 algorithm workloads](pq-dnssec-algorithms-9f3b9e2.json)
and [55 policy scenarios](pq-dnssec-policy-9f3b9e2.json) passed twice each.
Those policy scenarios use DoT for their encrypted routes.

Reproduce the original and Rust HTTP/2 cases with
`bash tools/reference/capture_resolver_reply.sh --ecs-capped-doh2` and
`cargo +1.99.1 test --locked --offline -p tdnsd --test resolver_tls_policy`.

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
