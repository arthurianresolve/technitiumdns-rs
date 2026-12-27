# UDP receive and truncation at `1e53ee8f`

The [first](a.json) and [second](b.json) optimized builds each ran
`S03-UDP-DEST-RECEIVE-WILDCARD`, `-CONCRETE` and `-TRUNCATED` twice in
isolated loopback namespaces. All twelve processes and raw profiles were
distinct. Both builds reproduced the receive and truncation pairs at
`udp_destination.rs:52:12` and `121:16` and rejected all seven controls.
Raw replay reconstructed every profile. Independent review remains open.
These harness results grant no daemon release or accepted MC/DC credit.

The [previous reports](../receive-harness-18046747/README.md) failed the
runtime check after the resource reporting changes. Checking the archived
build in another worktree also failed because the generated module path
included the producer's checkout directory. The new collector creates
`.reference` when absent and copies the original Rust harness unchanged.
Its relative module path resolves to the same adapter from both locations.
The verifier requires identical source and compiled harness digests.
A clean checkout at a different path verified both reports and independently
captured and replayed six more profiles, excluded from the twelve above.

Run the following from the repository root with the pinned nightly and
LLVM tools installed. Each collector invocation prints its report path.
Pass the two containing directories to the raw audit.

```sh
python3 -B tools/decision-coverage/s03_udp_destination_single.py
python3 -B tools/decision-coverage/s03_udp_destination_single.py
python3 -B tools/reference/verify_s03_receive_harness.py --audit RUN_A RUN_B
python3 -B tools/reference/verify_s03_receive_harness.py
PYTHONPATH=tools/reference python3 -B -m unittest test_s03_receive_harness
```
