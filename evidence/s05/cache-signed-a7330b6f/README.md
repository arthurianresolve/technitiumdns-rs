# Signed cache replay at `a7330b6f`

Each schedule ran twice on the [stock daemon](../integrated-forwarder-a7330b6f/build.json)
and twice on the [cache observer](../cache-state-a7330b6f/report.json)
in separate loopback namespaces. Both used the same signed peer. The
iterative startup checks used a separate locked build with DNSCrypt and
fixture roots enabled.

| Schedule | Cases per run | Observer snapshots across both runs |
| --- | ---: | ---: |
| [Private and public source controls](private-routes.json.gz) | 92 | 432 |
| [TCP routes](private-tcp-routes.json.gz) | 42 | 168 |
| [Additional routes](private-additional-routes.json.gz) | 46 | 184 |

Private prefixes stayed off the upstream wire, public controls reached
the peer and warm reads required zero additional queries. The
[iterative boundary](iterative-cache-boundary.json.gz) covered 48 daemons
and 96 snapshots. The [signed UDP schedule](udp-checked-ecs-cache.json.gz)
covered 48 replies and 24 snapshots across eight daemons. Checked and
checking-disabled entries remained separate.

The first second-pass observer capture for the 92-case schedule emitted
an unexplained `Error:` prefix on combined output. The collector exited
successfully and the report validated. We excluded it and repeated that
capture with separate output streams. The replacement produced no stderr
and matched all 92 route, validation, reply, disclosure and peer-count
results.

Follow the [capture procedure](../cache-signed-608c18b5/README.md#reproduction)
at `a7330b6f`. The [checker](../../../tools/reference/s05_cache_builds.py)
reproduced all five compressed reports from normalized inputs and pins the
[previous reports](../cache-signed-d91aae8d/README.md) to their original
builds. [Independent review](../COMPATIBILITY-ADJUDICATION.md) remains open.
