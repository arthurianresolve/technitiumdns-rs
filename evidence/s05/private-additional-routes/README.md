# Private-source ECS on default encrypted and named UDP routes

Two stock and two observer runs exercised 46 additional route/source cases
per run on VM108. Runtime objects match `68700e9`. The matrix covers default
DoT, default DoH/2 and native UDP forwarding zones, with validation off/on.
It uses the same private IPv4/IPv6 recipes and public-prefix controls as the
[initial signed matrix](../private-routes/README.md).

[Stock A](stock-a.json) · [Stock B](stock-b.json) ·
[Observer A](observer-a.json) · [Observer B](observer-b.json)

All 368 client replies in 184 fresh daemons contained the expected A and
algorithm-15 RRSIG, with AD matching route validation. Private prefixes were
withheld upstream, explicit client prefixes returned with scope zero, and
warm reads made no extra peer requests. Public controls disclosed the
expected ECS and published scoped entries. The observer pair adds 184 direct
cache snapshots, checking unscoped publication, selected answer identity,
validation partitions, scope indexing and reserved-byte accounting.

With the initial 92-case matrix and [42-case TCP extension](../private-tcp-routes/README.md),
the privacy schedules now cover 180 cases per executable across default,
conditional and named UDP/TCP/DoT/DoH routes. Across all four runs this is
1,440 client replies in 720 fresh daemons and 784 observer snapshots. The
[admission controls](../iterative-cache-boundary/README.md) establish that
ECS-enabled iterative and DNSCrypt routes are unsupported. The UDP signing
peer's public-IPv6 limitation remains explicitly documented in the initial
matrix; private IPv6 runs on every route.

Capture with `replay_private_ecs_routes.py --coverage additional`, normalize
with `export_private_ecs_routes.py`, and verify with
`verify_private_ecs_routes.verify(folder)`. Reports bind source, binaries,
runtime objects, normalization and the observer overlay. Raw captures and
temporary credentials remain outside Git. This is functional evidence for
the listed recipes. Broader special-use classes, other ECS scope/view
schedules, performance and independent approval remain open.
