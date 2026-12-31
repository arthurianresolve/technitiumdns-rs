# Current private ECS route packages

These reviewed, normalized packages replace the older `c76eb208` private-route
cohort for current-runtime qualification. The captures were collected from
source `e9f2c737cbf198569c15945f2f19ea7e67d2c62d` and bind each stock run to
the integrated-authority daemon and peer, and each observer run to the
independently qualified cache observer build. The verifier pins each package
SHA-256 and retains the `c76eb208` package in its historical archive checks.

| Schedule | Cases per run | Distinct daemon process IDs |
| --- | ---: | ---: |
| `private-routes` | 92 | 368 |
| `private-tcp-routes` | 42 | 168 |
| `private-additional-routes` | 46 | 184 |
| **Total** | **180** | **720** |

Each schedule includes two stock and two observer captures. Package contents
are normalized evidence; raw packet captures and temporary credentials are
not included.
