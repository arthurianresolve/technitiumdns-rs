# VM108 mixed-TTL cache replay at `c1ee97d7`

The [replay plan](REPLAY-PLAN.md) and [machine-readable plan](plan.json)
preceded the [four complete runs](report.json). Each process completed
256 cycles of 544 replies. All 557,056 replies matched. The `825426c5`
baseline refetched the hot name once per cycle. The candidate made zero
such requests. The two ID-wrap controls for each binary also passed.

The [checker](../../../tools/reference/verify_vm108_cache.py) binds each
run to its release build and verifies the workload, counters and memory
samples. The [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay)
tracks the later Q046 test change. This shared-host diagnostic supplies
neither a deployment limit nor a matched performance comparison.
