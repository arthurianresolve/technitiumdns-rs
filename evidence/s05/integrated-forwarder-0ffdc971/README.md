# Integrated forwarding at `0ffdc971`

All five [build roles](build.json) were rebuilt for this runtime. The locked
Rust 1.99.1 release suite passed all 62 forwarding tests, including the
multi-target EDNS option isolation case. The [first](run-a.json) and
[second](run-b.json) release passes retain the cache and failure schedules.

Across 162 daemon processes the [signed runs](integrated-a.json) and
[reverse pass](integrated-b.json) included 94 live authority controls.
Six [DoT](ecs-dot-exact.json) and [DoH/2](ecs-doh-exact.json) ECS schedules
produced 512 replies and 256 observed selections. The [denial replay](cache.json)
checked 16 publications against the [paired comparison](comparison.json).
The original observations remain frozen. Signature, ECS, DO and lifetime
differences still need independent review.

Run `python3 -B tools/reference/verify_integrated_forwarder.py` to check this
cohort and the [earlier replay](../integrated-forwarder-68857437/README.md).
These correctness runs make no throughput or latency claim.
