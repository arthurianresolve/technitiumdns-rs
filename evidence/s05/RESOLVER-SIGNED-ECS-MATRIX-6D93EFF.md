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

## Current-candidate refresh at `d0e5bc0`

The six schedules were repeated at
`d0e5bc0b72ead3807dd3221f1596df6d01d6ebc4` after clearing only reproducible
Cargo build artifacts to recover disk space. Each schedule again used two
stock daemons and two cache-observer daemons in fresh user and network
namespaces. Each record binds the current full runtime source and tool tree;
the integrated evidence verifier checks all six records against the exact
overlap, exact-source and zero-cap schedule definitions.

The refresh contains 512 Rust client replies: 256 from stock daemons and 256
from instrumented daemons. The instrumented runs add 256 cache observations
across IPv4/IPv6, DoT/DoH/2, both policy views and both overlap insertion
orders.
Configured source caps, validation-chain isolation, cache freshness and
cross-view separation passed. The measured narrow-versus-broad selection and
client ECS echo behavior remain recorded compatibility differences against
the pinned original. RFC 7871 selection and response rendering remain the
intended Rust behavior; each original difference still needs its own reviewed
deviation decision. The replay does not provide that approval.

Detailed current-source records:
- [`DoT overlap`](resolver-signed-ecs-dot-overlap-d0e5bc0.json)
- [`DoT exact-source`](resolver-signed-ecs-dot-exact-d0e5bc0.json)
- [`DoT zero-cap`](resolver-signed-ecs-dot-zero-cap-d0e5bc0.json)
- [`DoH/2 overlap`](resolver-signed-ecs-doh-overlap-d0e5bc0.json)
- [`DoH/2 exact-source`](resolver-signed-ecs-doh-exact-d0e5bc0.json)
- [`DoH/2 zero-cap`](resolver-signed-ecs-doh-zero-cap-d0e5bc0.json)
