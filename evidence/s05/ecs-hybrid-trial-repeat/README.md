# MI-028 independent hybrid ECS scope-index repeat

This is the second source-bound paired `S05-ECS-001` capture. It uses the same
scanner revision (`10f2e50cd96cf6c200478852f1ad4c6db86b8b09`), candidate
revision (`96fc4a13b8a5a1cfc6a9852d5d1b7353e370ec47`), workload, toolchain and
alternating process order as the first capture described in
[`ecs-hybrid-trial`](../ecs-hybrid-trial/README.md). Each capture built and
ran scanner, candidate, candidate, scanner in four fresh processes.

The report records IPv4 and IPv6 workloads at 1, 2, 4, 16 and 64 scopes per
key. Each process used two warmups and seven timed samples per workload. The
sample contract checked answer identity, public ECS scope, TTL, replacement
and final entry and byte release. Separate preflight checks covered exact-source
fallback, stale retry, mixed families, view isolation, over-limit rejection
and eviction.

The source-bound report and raw process logs are retained here. The verifier
reconstructed all summaries and ratios and confirmed the expected source,
input, workload and process-order bindings:

```sh
python3 -B tools/perf/ecs_scope_index_profile.py \
  --folder evidence/s05/ecs-hybrid-trial-repeat
```

Use the combined range table in the parent README for the two-capture summary.
This repeat improves confidence in the isolated lookup crossover, but its
shared-host microbenchmark still does not establish a deployment speedup.
