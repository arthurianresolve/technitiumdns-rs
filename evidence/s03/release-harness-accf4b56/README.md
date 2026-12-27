# Historical S03 release-profile harness observations

Two isolated release-profile builds bind the four deadline and TLS policy
cases to runtime commit `accf4b562e41cd9dd345e4adbc6b61d879224b0d` and crate
tree `9e4dc2001ed7fff7f1eb304e585bdd0573ca1625`. The [first](a.json) and
[second](b.json) reports have distinct binaries, synthetic certificates and
raw profiles. Both runs reproduce the same four source-resolved candidate
pairs and all seven negative controls.

The current condition sites are derived from the exact source text in each
named function before matching LLVM mappings. The two egress deadline cases
exercise the same peer with one successful connection and one expired deadline.
The TLS cases verify the provider selection, protocol-version branch, trust
digest partition, and the synthetic peer's handshake outcomes.

The reports identify the optimized harness binary, compiler, lockfile, source
inputs, application output, peer output and per-case LLVM export. Raw profiles,
private keys and build directories remain under ignored `.reference` storage.
The separate harness establishes no `tdnsd` release coverage, accepted MC/DC
credit or complete S03 denominator. Independent review remains pending.

This group is retained for its recorded source scope. The current-source
qualification is in [release-harness-8f28c25d](../release-harness-8f28c25d/README.md).
Run the archived checks and focused tests with:

```sh
python3 -B tools/reference/verify_s03_release_harness.py
PYTHONPATH=tools/reference python3 -B -m unittest test_s03_release_harness
```

For fresh raw collection, use `python3 tools/decision-coverage/s03_release_cases.py`
twice and retain the printed directories outside Git. Reconstruct both runs
with `python3 tools/reference/verify_s03_release_harness.py --audit RUN_A RUN_B`.
