# Forwarding after route and reply sharing

The [build record](build.json) binds the Rust 1.99.1 runtime at `0679be00` to
five executable roles and 118 inputs, including 82 test and fixture inputs.
All 134 release forwarding tests passed. The two stock runs matched the
frozen cache and retry outcomes.

The [comparison](comparison.json) and signed ECS records cover 162 daemon
processes. They include 94 co-hosted authority controls, 512 signed replies
and 256 snapshots across the six DoT and DoH ECS schedules, and 16 denial
publications. An initial observer checkout omitted a required input. Only
the successful observer rerun with the complete checkout was published.

Run `python3 -B tools/reference/verify_integrated_forwarder.py` to check
the current publication. The [preceding cohort](../integrated-forwarder-d063d3e0/README.md)
retains its own build and archive digest. Independent review, compatibility
dispositions and target-host performance remain open.
