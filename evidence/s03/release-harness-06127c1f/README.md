# Current S03 egress and TLS policy harness

Two independently compiled optimized nightly harnesses qualify the frozen
deadline and TLS policy cases against runtime commit
`06127c1f8ffc12301a0a99a2db8c25c86d6c2186`. The [first](a.json) and
[second](b.json) reports bind the complete runtime snapshot, collector inputs,
compiler, lockfile, isolated peer observations and compiled condition sites.
Their executable and certificate identities differ, and all eight raw
profiles are distinct.

Both runs reproduce four source-resolved candidate pairs and reject all seven
negative controls. The `crates/tdns-transport/src/egress.rs` SHA-256 is
`07136d5da2c5b01ca358ef3b70a6a1d80313bbf20eabf63f011bfb65996f313e` in both
builds. Raw profile reconstruction and application/peer outcomes passed.

The measured executable is a standalone release-profile harness. It
does not add accepted MC/DC credit or a complete S03 denominator. Independent
review remains pending. Earlier release harnesses retain their original source
pins and archived scope.

```sh
python3 -B tools/reference/verify_s03_release_harness.py
PYTHONPATH=tools/reference python3 -B -m unittest test_s03_release_harness
python3 -B tools/reference/verify_s03_release_harness.py --audit RUN_A RUN_B
```
