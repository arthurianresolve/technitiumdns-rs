# Native DoQ views after shared client admission

Producer: **`8f9330b9`**; frozen stock daemon: **`9dc5d471`**.
`S05-FORWARD-005`, `S05-DOQ-SESSION-ISOLATION`, Q033. Eight recorded daemons
returned **56 byte-identical pinned-original replies** in two repetitions.
Four additional control daemons ran the unchanged driver before recording.
All processes used isolated synthetic loopback peers.

[Inputs](inputs.json) · [Report](report.json) ·
[Capture, verifier and raw auditor](../../../tools/reference/doq_views_evidence.py) ·
[Stock build parent](../waiter-deadlines-admission-refresh/report.json)

The seven-step schedule is unchanged. Each default run opened five authenticated
connections; each opt-in reuse run opened two, one per view. Direct handshake,
stream, client/peer packet, source-socket and quiet-window observations preserve
the connection mapping and private-view boundaries. Both warm reads added no
peer request. Recording and unrecorded controls have identical outcomes.

The versioned parent descriptor binds the exact committed build report and
checksum into the producer's source manifest. Stock was rebuilt with locked
offline Rust 1.99.1 after cleaning every repository path dependency; its compiler
stream confirms 12 freshly compiled repository artifacts. The retained build and raw
observations pass audit. The [earlier campaign](../doq-views-lifecycle/README.md)
remains immutable evidence at its recorded source.

```sh
python3 -B tools/reference/doq_views_evidence.py
python3 -B -m unittest discover -s tools/reference -p test_doq_views_evidence.py
python3 -B tools/reference/doq_views_evidence.py --audit LOCAL_CAPTURE_DIRECTORY
```

No process failed or retried in this campaign. Raw packets, certificates, local
configuration, paths and executables remain private. Only reviewed packet-free
synthetic observations enter Git. The default verifier requires current-runtime
identity. Release-condition mappings, other lifecycle and cancellation schedules,
peer capacity and representative load retain separate obligations. Compatibility
approval, measured structural coverage and integrated acceptance remain open.
