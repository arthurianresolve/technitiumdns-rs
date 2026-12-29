# Integrated forwarding at `c1ee97d7`

The [five build roles](build.json) use the Rust tree at `c1ee97d7`.
The signed stock executable had the same SHA-256 digest as the [audited daemon](../denial-corpus-c1ee97d7/build.json)
used for the [nine signed comparisons](../signed-original-e2446ad6/README.md).
All 62 locked Rust 1.99.1 release tests passed. Both [stock A](run-a.json)
and [stock B](run-b.json) reproduced the cache and retry outcomes.

The two signed authority runs ([A](integrated-a.json) and [B](integrated-b.json))
agreed across 94 distinct processes. With the six signed DoT and DoH ECS
schedules and the [scoped denial comparison](comparison.json), the full
replay used 162 distinct processes. The verifier checked 94 authority
controls, 512 signed replies, 256 selections and 16 denial publications.

Run `python3 -B tools/reference/verify_integrated_forwarder.py` from the
repository root. The [earlier replay](../integrated-forwarder-1618ca97/README.md)
retains its own source and fixture checks. Signature, ECS, DO and lifetime
differences remain under review. No deployment performance was measured.
