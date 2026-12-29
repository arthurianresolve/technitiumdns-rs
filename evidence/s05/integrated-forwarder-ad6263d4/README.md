# Integrated forwarding at `ad6263d4`

The [five build roles](build.json) used the admission source from `e0250dfb`.
The signed stock executable matched the [audited daemon](../denial-corpus-e0250dfb/build.json)
used for the [nine signed comparisons](../signed-original-ad6263d4/README.md).
All 62 locked Rust 1.99.1 release tests passed. Both stock passes
([A](run-a.json) and [B](run-b.json)) reproduced the earlier cache and retry outcomes.

The two signed authority runs ([A](integrated-a.json) and [B](integrated-b.json))
returned the same results across 94 distinct processes. An earlier attempt
on a superseded build stopped on a peer-count mismatch. Both new runs used
the full schedule and passed the original peer-count checks. The verifier
requires four source files and twelve fixtures in each manifest and checks
their committed digests together.

Including the six signed DoT and DoH ECS schedules and the
[scoped denial comparison](comparison.json), the campaign covered 162
distinct processes. It verified 94 authority controls, 512 signed replies,
256 observed selections and 16 denial publications.

Run `python3 -B tools/reference/verify_integrated_forwarder.py` from the
repository root. The [earlier replay](../integrated-forwarder-444c2cfe/README.md)
predates process descriptor reporting. Signature, ECS, DO and lifetime
differences still need independent review. The runs give no deployment
performance credit.
