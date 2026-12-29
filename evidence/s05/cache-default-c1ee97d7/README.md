# Cache comparisons at `c1ee97d7`

The [ordinary release and development observer](build.json) repeated
[13 default-feature schedules](schedules.json.gz) across 72 daemon
processes. Four UDP port-reuse runs and the [plain-retry comparison](../plain-retry-cache/)
passed. The [separate padding build](../encrypted-padding/rust-regression-c1ee97d7.json)
reproduced the release binary digest and verified 16 replies in two
isolated runs.

The [stale TTL replay](../stale-ttl-c1ee97d7/report.json.gz) recorded
240 replies, 152 peer exchanges and 156 snapshots across 72 processes.
Of 108 paired comparisons, 36 differed. The [background admission replay](../background-c1ee97d7/report.json.gz)
repeated 24 prefetch, refresh and mixed-load trials.

The [signed cache schedules](../cache-signed-c1ee97d7/) used the
[fixture-root daemon and peer](../integrated-forwarder-c1ee97d7/build.json)
and the [cache observer](../cache-state-c1ee97d7/report.json). Each role
ran twice. Standard, TCP and additional private ECS schedules verified
92, 42 and 46 cases per run. The iterative boundary used 48 daemon
processes and checked UDP used eight. The UDP collector rejected an
incompatible Python dependency before capture. The successful runs used
the required `cryptography` 43.0.0.

Run `python3 -B tools/reference/verify_s05_followups.py` for the individual
results. The [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md#current-replay)
tracks the remaining schedules and review requirements.
