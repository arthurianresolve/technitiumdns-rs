# Forwarding with Q046 socket accounting

The [build record](build.json) binds five distinct executables to
`bc8be5d9` and 118 inputs, including 82 forwarding test and fixture inputs.
The locked Rust 1.99.1 release suite passed all 134 tests. Both ordinary
runs matched the retained cache and retry outcomes.

The [comparison](comparison.json), authority trials and six signed ECS
schedules cover 162 daemon processes. These include 94 authority controls,
512 signed DoT and DoH replies, 256 cache snapshots and 16 denial
publications. An initial cache observer stopped before the first trial
because its sparse checkout omitted the frozen fixtures. Both trials
passed after the exact inputs were restored from the producer revision.

Replay with `python3 -B tools/reference/verify_integrated_forwarder.py`.
The [previous cohort](../integrated-forwarder-0679be00/README.md) retains
its digest. Independent review, compatibility dispositions and target-host
qualification remain open.
