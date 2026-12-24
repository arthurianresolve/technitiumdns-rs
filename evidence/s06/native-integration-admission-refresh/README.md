# Native routing and referrals after shared client admission

Producer: **`8f9330b9`**; frozen stock daemon: **`9dc5d471`**. Thirty-eight
recorded daemons supply **450 client observations** across two routing and two
referral runs. Nineteen additional control daemons ran the unrecorded schedules
first. All retained observations and source/build artifacts passed raw audit.

[Report](report.json) ·
[Capture, verifier and raw auditor](../../../tools/reference/native_integration_evidence.py) ·
[Stock build parent](../../s05/waiter-deadlines-admission-refresh/report.json) ·
[Earlier snapshot](../native-integration-lifecycle/README.md)

Each routing run retains the fallback and 80 cold/warm pairs, including actual
selected peers, response hashes, route impact and warm work. Each referral run
keeps bound and unbound child behavior separate and executes the child-probe
controls. Measured quiet windows, process identities, namespace witnesses and
configuration hashes remain mandatory. Recorded and unrecorded results agree
with the frozen independent expectations.

The six stricter forwarding refusals and two unbound child referrals remain
pending under `S06-FWD-RECURSION-PERMISSION` and
`S06-EXPLICIT-DELEGATION-BINDING` in the
[deviation register](../../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
They are retained separately from matching outcomes.

A versioned descriptor binds the exact committed daemon parent and checksum
into the source manifest. Stock was rebuilt with locked offline Rust 1.99.1;
all 12 repository path artifacts compiled. Current-runtime verification remains
mandatory. The previous report and its original scope remain immutable.

```sh
python3 -B tools/reference/native_integration_evidence.py
python3 -B -m unittest discover -s tools/reference -p test_native_integration_evidence.py
python3 -B tools/reference/native_integration_evidence.py --audit LOCAL_CAPTURE_DIRECTORY
```

No process failed or retried. Raw packets, configuration, local paths and
executables remain private. This restores the recorded native routing/referral
scope on the shared client-admission runtime. The legacy forwarding-index
comparison against the pinned original and prior linear scan is separate.
General iterative resolution, signing, other lifecycle and load schedules,
measured structural coverage, independent compatibility decisions and integrated
S03/S05/S06 acceptance remain open.
