# Native route pairs at `90c79f6e`

The merged [Q046 test documentation](../../../crates/tdnsd/tests/q046_resource_comparison.rs)
changed the pinned `crates` tree again. The [collector](../../../tools/reference/capture_native_route_pairs.sh)
repeated the two isolated passes. The three executable hashes matched
the [earlier run](../native-route-pairs-458cdc94/README.md). The checker
verified all seven cohorts and rejected the mutation controls.

* S05-ECS-001 cap zero [A](cap-zero-a.json) and [B](cap-zero-b.json)
  reproduced the cold /24 response. The original returned source zero
  on the cold read. The difference remains open for review.
* S05-ECS-001 unsolicited ECS [A](iterative-ecs-a.json) and [B](iterative-ecs-b.json)
  returned SERVFAIL in both validation modes with no extra warm peer work.
* S05-NEG-MINIMIZED-001 [A](iterative-nxdomain-a.json) and [B](iterative-nxdomain-b.json)
  passed all 360 replies across two sets of 36 five-phase scenarios.

Run `python3 -B tools/reference/verify_native_route_pairs.py` to check the
committed reports. The [build cache measurements](../native-route-pairs-873d46f8/README.md#build-reuse)
and [collector profiles](../EVIDENCE-SYNERGIES.md#route-checker-and-collector)
describe the tooling workload separately.
