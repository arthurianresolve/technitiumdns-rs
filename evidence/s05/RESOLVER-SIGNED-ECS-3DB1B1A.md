# Q043 signed ECS over DoT and HTTP/2 DoH

At `3db1b1af05ea6c570453508df5c8d0dbce92cd97`, the Rust daemon
repeated `S05-ECS-001` with signed overlap and exact-source schedules.
The replay covered IPv4 and IPv6 ECS over IPv6 DoT and DoH/2, in both
ordinary and strict policy views. The Ed25519 delegation exercised
ordinary validation under both policies. Each profile included two
independent repetitions per family and insertion order where applicable.

| Rust schedule | Isolated daemon runs | Client replies | Selected cache entries |
| --- | ---: | ---: | ---: |
| [DoT overlap](resolver-signed-ecs-dot-overlap-3db1b1a.json) | 16 | 128 | 64 |
| [DoH overlap](resolver-signed-ecs-doh-overlap-3db1b1a.json) | 16 | 128 | 64 |
| [DoT exact source](resolver-signed-ecs-dot-exact-3db1b1a.json) | 8 | 80 | 40 |
| [DoH exact source](resolver-signed-ecs-doh-exact-3db1b1a.json) | 8 | 80 | 40 |

All 416 replies carried AD and passed an independent signature check. None of
the 192 warm or post-expiry requests caused upstream work. For each overlap
trial, Rust selected the narrower answer while both scopes were live and
removed the expired narrow entry on the post-expiry read. The exact-source
trials reused the equal-source entry, fetched the shorter and capped source
variants, and used the newly installed covering entry on the next equal-source
read. The observer agreed with stock packet and peer outcomes.

Each ordinary and strict route sent 16 cold peer queries per overlap trial,
matching the [prior overlap runs](PQ-DNSSEC-DS-SIGNAL-999407E.md). Each route
sent 24 per exact-source trial. At [the earlier exact-source checkpoint](RESOLVER-DOT-ECS-CANDIDATE.md#signed-doh-overlap-and-exact-source-fallback),
the ordinary route sent 24 and the strict route sent 48. Each Rust exact
trial makes three cold leaf requests per route. The pinned original sends
nine cold peer requests on each schedule per source partition, including two
leaf requests. Its longer-source query reuses the shorter-source exact entry.

## Pinned comparison

The [fresh pinned Technitium capture](resolver-original-signed-ecs-3db1b1a.json)
repeated 208 replies and direct cache reads in 48 original processes. Its
typed client replies, upstream flags, ECS packets and peer counts match the
[reviewed earlier capture](resolver-original-signed-ecs-5de1604.json). It
selected the broader answer while both scopes were live and retained the
expired narrow record as stale. It also retained the earlier exact-source
outcomes and echoed the capped source on cold overlap replies. Rust echoed
the client host source. Both implementations served the broader authenticated
answer after expiry.

## Verification

The matrix command compiles one stock build and one disposable observer build
from the same source. The daemon identities are fixed across all four profiles.
Capture uses Rust 1.99.1 and locked Cargo dependencies, dnspython 2.9.2,
cryptography 51.0.1, h2 4.3.0 and Linux user/network namespaces. The original
used pinned S00 assemblies and .NET SDK 10.0.405.

The old offline comparator accepted an altered client ECS source on a warm
overlap reply, an omitted DoT transport observation and a false upstream DO
flag. Current captures require the real transport, typed RD, CD and DO flags,
and the client source prefix. The focused mutation tests reject missing or
changed fields. The 48 Rust processes, 48 original processes and source
identities are checked from the saved evidence.

```sh
"$VENV/bin/python" -B tools/reference/replay_signed_ecs_overlap.py --matrix
REFERENCE_PYTHON="$VENV/bin/python" bash tools/reference/capture_original_signed_ecs.sh "$CAPTURE_DIRECTORY"
python3 -B tools/reference/verify_evidence.py
```

Q043 remains open for independent compatibility and decision-coverage review
and the remaining route, source, view and validation schedules. The comparison
covers the two encrypted forwarding transports and the recorded signed
positive-answer cases.
