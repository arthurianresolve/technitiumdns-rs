# Native route pairs at `458cdc94`

The [collector](../../../tools/reference/capture_native_route_pairs.sh)
repeated both isolated passes after the Q046 test assertion changed the
pinned `crates` tree. Cargo reused the locked Rust 1.99.1 builds. All three
executable digests matched the [previous run](../native-route-pairs-873d46f8/README.md#build-reuse).
Both passes completed before comparison. The checker verified the source
manifests, namespaces, distinct process IDs and paired observations.

| Case | Reports | Result |
|---|---|---|
| S05-ECS-001 | [Cap zero A](cap-zero-a.json) and [B](cap-zero-b.json) | Rust returned /24 on both explicit-client reads. The retained original returned source zero cold and /24 warm. |
| S05-ECS-001 | [Unsolicited ECS A](iterative-ecs-a.json) and [B](iterative-ecs-b.json) | Both validation modes returned SERVFAIL and repeated the answer without further peer work. |
| S05-NEG-MINIMIZED-001 | [NS denial A](iterative-nxdomain-a.json) and [B](iterative-nxdomain-b.json) | Each pass covered 36 scenarios in five phases. All 360 replies and peer counts passed. |

Run `python3 -B tools/reference/verify_native_route_pairs.py` to replay the
cohorts, including the [post-merge run](../native-route-pairs-90c79f6e/README.md). The earlier cohorts retain their own source checks. Independent
review of the ECS difference remains open.
