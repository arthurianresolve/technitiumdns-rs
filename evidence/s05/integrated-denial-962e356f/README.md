# Supplemental current-source zero-denial pair

`S05-STALE-ZERO-DENIAL` now has two additional stock captures and two additional
cache-observer captures at producer `962e356f6c0f28d469d8eb6416e7612a6f4db50d`.
They use **four distinct fresh daemon processes in four isolated loopback
network namespaces**. Both stock observations pass the frozen original-packet
comparison and all nine rejection controls. The two observers expose **16 cache
publications** and reject six missing-field controls each. The same **18
original/Rust differences** remain visible and pending independent review.

The [manifest](manifest.json) pins the four normalized reports, actual execution
commands, source, process IDs, raw-trace hashes and build reference. Raw packets,
state, images and logs stay in ignored private storage. No raw capture file is
part of this publication.

These observations use the actual retained stock and observer executables built
at `6e772bdb`; their build identities are preserved. The stock is the ordinary
default-feature release daemon. The observer is the separate default-feature
dev build with only the existing `pool.rs`/cache-probe instrumentation. Both
actual executables, Cargo compiler streams and build/clean logs were reread and
matched against the frozen build record. Its unmodified parent runtime
qualifies against the current candidate. The retained observer checkout has
only the exact recorded pool/probe overlay, byte-identical to the current
unmodified pool plus that probe. This is a fresh physical capture on qualified
retained images, with no rebuild or relabelled build source.

The preceding integrated-forwarder replay rejected the old zero-denial report's
`crates/tdns-transport/tests/encrypted.rs` digest after the standalone DoH
client-view regression changed that file. Fresh stock observations record its
actual new bytes; the verifier retains its strict source checks. The new cache
observations are matched to the exact normalized stock reports and actual
observer image. Original expectations and every older report remain unchanged.

Concurrent `dev` work supplies the separate
[primary denial pair](../integrated-forwarder-e306c919/comparison.json).
The integrated verifier requires both current pairs. It keeps the original
162-process primary count and reports this additional four-daemon/16-publication
scope separately. The supplemental PIDs must be disjoint from all primary
observations, and both stock/observer images must match the primary build roles.
No primary observation is counted as a new supplemental execution.

Six regression/rejection tests cover the complete current pair, changed parent
images, reused primary PIDs, stale runtime source, altered observations and
private raw-trace separation. Passing this supplement grants no independent
disposition, performance, structural-coverage credit or slice acceptance.
Q027 and the original deviations remain open.

```sh
python3 -B tools/reference/verify_integrated_denial_supplement.py
python3 -B tools/reference/verify_integrated_forwarder.py
python3 -B -m unittest discover -s tools/reference -p 'test_integrated_denial_supplement.py'
```
