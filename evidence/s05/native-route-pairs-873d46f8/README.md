# Native route pairs at `873d46f8`

The [collector](../../../tools/reference/capture_native_route_pairs.sh)
ran twice on the merged Q046 test tree. Each invocation ran the two
passes concurrently, with separate namespaces and per-pass logs. Both
sets passed all three comparisons. This directory retains the first
complete set of six normalized reports. The repeat remains private.

| Case | Reports | Observations |
|---|---|---|
| S05-ECS-001 | [Cap zero A](cap-zero-a.json) and [B](cap-zero-b.json) | The explicit /24 client received /24 on both Rust reads. The retained original returned source zero cold and /24 warm. |
| S05-ECS-001 | [Unsolicited ECS A](iterative-ecs-a.json) and [B](iterative-ecs-b.json) | Both validation modes returned SERVFAIL and repeated the answer without further peer work. |
| S05-NEG-MINIMIZED-001 | [NS denial A](iterative-nxdomain-a.json) and [B](iterative-nxdomain-b.json) | Each pass verified 36 scenarios in five phases. All 360 replies and their peer counts passed. |

## Build reuse

The checkout keeps one ignored Cargo target at `.reference/native-route-target`.
A file lock covers the three locked, offline Rust 1.99.1 builds and the
copies into the private run directory. The two daemon builds share a
Cargo output path, so each copy must finish before the next build starts.
The lock is released before capture. Each pass checks the private hashes
and the revision before the checker can compare reports.

The first run started with cached dependencies and rebuilt the project
crates. On the second run Cargo reported no compilation and 0.10 seconds
for each build command. The ordinary daemon, fixture-root daemon and
development peer each matched their respective first-run SHA-256 digest.
This observation covers build reuse on one checkout. It establishes no
capture throughput or DNS performance result.

Run `python3 -B tools/reference/verify_native_route_pairs.py` to check all
cohorts, including the [repeat after the Q046 assertion fix](../native-route-pairs-458cdc94/README.md). The [previous replay](../native-route-pairs-87a08498/README.md)
records the checker workload. Independent review remains open.
