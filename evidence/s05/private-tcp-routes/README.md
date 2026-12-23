# Private-source ECS over native TCP forwarding

Two stock and two observer runs exercised 42 route/source cases per run on
VM108. Runtime objects match `68700e9`. The matrix extends the
[signed private-route checks](../private-routes/README.md) to TCP default,
conditional and named forwarding-zone routes, with validation off and on.

[Stock A](stock-a.json) · [Stock B](stock-b.json) ·
[Observer A](observer-a.json) · [Observer B](observer-b.json)

Each case starts a fresh daemon. Inferred private IPv4, explicit private IPv4,
TEST-NET, benchmarking, inferred IPv6 ULA and explicit IPv6 ULA sources disclose
no ECS upstream. Explicit client prefixes return with scope zero. The second
source reads the same unscoped answer without additional peer work. Public IPv4
controls send ECS and publish scoped entries. All 336 client replies contain
the expected A and algorithm-15 RRSIG, with AD matching route validation.
Cold peer work is eight queries with validation and one without it.

The observer pair records 168 snapshots. Each case publishes one answer and
selects that entry warm. The checks include validation state, signature
requirements, scope indexing, reserved byte accounting and process identity.
The uninstrumented binary supplies the matching wire and peer-work controls.

The development [TCP relay](../../../tools/reference/s05_tcp_peer.py) checks
native DNS-over-TCP framing and source binding, then forwards the unchanged
DNS bytes to the frozen UDP signing peer. Every recorded relay count matches
the signing peer trace; no framing or correlation error occurred. This is a
Rust TCP qualification using the locked signing fixture. It does not supply
a new Technitium TCP observation. The peer's public-IPv6 ECS limitation and
the independent unsigned IPv6 control are described in the linked matrix.

Capture with `replay_private_ecs_routes.py --coverage tcp` twice per executable
in fresh loopback-only namespaces, then normalize with
`export_private_ecs_routes.py`. Reports bind the collector, relay, runtime,
binary identities and observer overlay. Raw packets and temporary signing
credentials remain outside Git. `verify_private_ecs_routes.verify(folder)`
validates both pairs offline; the full evidence checker includes this folder.

DNSCrypt, the unscoped iterative boundary, broader special-use classes and
other Q043 combinations remain open. No performance, structural coverage or
independent approval is claimed.
