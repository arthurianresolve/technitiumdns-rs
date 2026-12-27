# Historical S03 egress and TLS policy harness

Two independently compiled optimized nightly harnesses qualify the frozen
deadline and TLS policy cases against runtime commit
`8f28c25dfca1db50a6b184d3b93ab53a10f18acb`. The [first](a.json) and
[second](b.json) reports bind the complete runtime snapshot, collector inputs,
compiler, lockfile, isolated peer observations and compiled condition sites.
Their executable and certificate identities differ, and all eight raw
profiles are distinct.

Both runs reproduce four source-resolved candidate pairs and reject all seven
negative controls. The `crates/tdns-transport/src/egress.rs` SHA-256 is
`07136d5da2c5b01ca358ef3b70a6a1d80313bbf20eabf63f011bfb65996f313e` in both
builds. Raw profile reconstruction and application/peer outcomes passed.

This is a separate release-profile harness, not `tdnsd` release coverage. It
does not add accepted MC/DC credit or a complete S03 denominator. Independent
review remains pending. Earlier release harnesses retain their original source
pins and archived scope.

See the [newer run](../release-harness-06127c1f/README.md) for current verification.
