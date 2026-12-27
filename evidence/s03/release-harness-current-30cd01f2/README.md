# Current S03 egress and TLS policy harness

Two independently compiled optimized nightly harnesses bind four frozen
egress deadline and TLS policy cases to runtime commit
`30cd01f21bbe22e41365935eb93159ef37d75b9b`. The reports retain complete
runtime and source identities, isolated peer outcomes, and compiled condition
sites. Both raw audits reconstructed all eight profiles; seven negative
controls were rejected by each build.

The campaign proposes four condition pairs. It records zero accepted pair
credit and no daemon release or complete-denominator credit. Independent review
remains pending.

Reproduce twice with a fresh build directory per invocation:

```sh
CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 python3 -B tools/decision-coverage/s03_release_cases.py
python3 -B tools/reference/verify_s03_release_harness.py --audit RUN_A RUN_B
python3 -B tools/reference/verify_s03_release_harness.py
PYTHONPATH=tools/reference python3 -B -m unittest test_s03_release_harness
```

Raw profiles, binaries, keys, and generated certificates stay in ignored
`.reference` storage. The committed reports contain normalized outcomes and
integrity hashes.
