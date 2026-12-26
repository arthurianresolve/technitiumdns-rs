# Integrated forwarder qualification after the ordinary denial corrections

All three producer revisions in the [build record](build.json) are
`f698fba4`, which includes published dev through `6ab07300`. The complete
runtime snapshot, committed/current capture inputs, standalone validation-peer
tree and executable identities are checked explicitly. Earlier integrated
groups retain their digests and qualify only their recorded runtime.

| Scope | Observed result |
|---|---|
| Explicit forwarding | Both FIFO/SIEVE/backoff runs match every frozen functional outcome. Host timings and RSS remain observations without performance qualification. |
| Signed authority integration | Two fresh runs each match all 109 frozen results and 47 authority controls. |
| Signed encrypted ECS | 64 daemons produce 512 replies and 256 observed cache selections over DoT/DoH, IPv4/IPv6, overlap/exact/zero-cap schedules and two views. |
| Zero-TTL denials | Two stock and two observer daemons verify sixteen publication snapshots against the exported candidate records and frozen reference expectations. Existing differences remain visible. |
| Release forwarding tests | All 57 compiled tests pass, preserving the original 56 regression names. |

Every applicable project/vendor build role freshly compiles all twelve targets,
including the peer with its actual validation feature. Five required image
identities are distinct. The frozen release image is separate from the daemon
replaced by the integration-test build. The 162 integrated authority/ECS/denial
daemon identities are unique. Reference outcomes were not regenerated from Rust.

The main integrated verifier passes, and 87 focused integration/transport tests
pass. The [capture procedure](../integrated-forwarder-9a58c9bb/README.md#reproduction)
and [retained ECS build helper](../../../tools/reference/capture_signed_ecs_builds.py)
apply, using Rust 1.99.1, dnspython 2.9.2, cryptography 51.0.1 and h2 4.3.0 in
isolated loopback namespaces. Raw captures, compiler streams and executables
remain outside Git; submitted packet fixtures use controlled synthetic inputs.

This verifies the listed integration cases. It does not execute the entire
new ordinary-denial review corpus, approve the new authority-view extensions,
resolve pending compatibility decisions, establish release MC/DC or grant
independent S05/S06 acceptance.
