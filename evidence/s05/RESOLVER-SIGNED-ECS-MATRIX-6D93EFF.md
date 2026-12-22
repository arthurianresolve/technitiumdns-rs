# Current-source signed ECS matrix at `6d93eff`

The current committed runtime replay exercised overlap, exact-source and zero-cap ECS schedules over native DoT and HTTP/2 DoH. Each schedule covered IPv4 and IPv6, both policy views, and independent stock and instrumented Rust daemon processes. Every record binds to source `6d93efffbdf1ceafe798bf1adc19cf802d8a46a1` and records its complete runtime snapshot, tool tree, executable hashes and process identities.

| Transport | Schedule | Rust client replies | Instrumented cache observations |
|---|---:|---:|---:|
| dot | overlap | 64 | 64 |
| dot | exact | 40 | 40 |
| dot | zero-cap | 24 | 24 |
| doh | overlap | 64 | 64 |
| doh | exact | 40 | 40 |
| doh | zero-cap | 24 | 24 |

All six records passed the current-source signed ECS and wire verifier. The integrated evidence verifier checks stock and instrumented roles, distinct process identities, expected peer work, cache entry selection and freshness, transport provenance, and source/tool hashes. These results establish the signed overlap/exact/zero-cap matrix for this source checkpoint. They do not compare every result against the pinned original server, adjudicate ECS compatibility deviations, or close the remaining Q043 route/source/view and independent review requirements.

Detailed records:
- [`dot overlap`](resolver-signed-ecs-dot-overlap-6d93eff.json)
- [`dot exact`](resolver-signed-ecs-dot-exact-6d93eff.json)
- [`dot zero-cap`](resolver-signed-ecs-dot-zero-cap-6d93eff.json)
- [`doh overlap`](resolver-signed-ecs-doh-overlap-6d93eff.json)
- [`doh exact`](resolver-signed-ecs-doh-exact-6d93eff.json)
- [`doh zero-cap`](resolver-signed-ecs-doh-zero-cap-6d93eff.json)
