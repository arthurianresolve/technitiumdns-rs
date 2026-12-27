# Signed ECS and iterative cache replay at `d91aae8d`

Each schedule ran twice on the [stock daemon](../integrated-forwarder-d91aae8d/build.json)
and twice on the [cache observer](../cache-state-d91aae8d/report.json) in isolated
loopback namespaces. Both builds used the same runtime inputs. The iterative
startup controls used a separate locked build with DNSCrypt and fixture roots.

| Schedule | Cases per run | Observer snapshots across both runs |
| --- | ---: | ---: |
| [Private and public source controls](private-routes.json.gz) | 92 | 432 |
| [TCP routes](private-tcp-routes.json.gz) | 42 | 168 |
| [Additional routes](private-additional-routes.json.gz) | 46 | 184 |

Across all 180 cases, private prefixes stayed off the upstream wire,
public controls reached the peer and warm reads required no further
peer queries. The [iterative boundary](iterative-cache-boundary.json.gz)
covered 48 daemons and 96 snapshots. The [signed UDP schedule](udp-checked-ecs-cache.json.gz)
covered 48 replies and 24 snapshots across eight daemons. Checked and
checking-disabled entries remained separate.

Use the [previous capture procedure](../cache-signed-608c18b5/README.md#reproduction)
at `d91aae8d` and the [current checker](../../../tools/reference/s05_cache_builds.py)
for export and verification. The checker reproduced all five compressed
reports from the normalized inputs. It also checks the previous reports
and their build manifests against their original digests. Compatibility
decisions remain [open](../COMPATIBILITY-ADJUDICATION.md).
