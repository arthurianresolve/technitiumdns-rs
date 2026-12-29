# Integrated forwarding after the UDP admission fix

At `444c2cfe`, the [five build roles](build.json) used the same runtime
as the [signed reference comparison](../signed-original-444c2cfe/README.md).
The locked Rust 1.99.1 release run passed all 62 forwarding tests. Both stock passes
([A](run-a.json) and [B](run-b.json)) reproduced the frozen cache and
retry outcomes.

The [forward](integrated-a.json) and [reverse](integrated-b.json) signed authority runs,
the six DoT and DoH ECS schedules and the [scoped denial comparison](comparison.json)
covered 162 distinct processes. The verifier checked 94 authority controls,
512 signed ECS replies, 256 observed selections and 16 denial publications.
Run `python3 -B tools/reference/verify_integrated_forwarder.py` from the
repository root to check the build identities and observations.

The [pre-admission run](../integrated-forwarder-1029825c/README.md)
remains historical. Signature, ECS, DO and lifetime differences still need
independent review. These schedules give no deployment performance credit.
