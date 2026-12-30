# Q046 DNSCrypt ownership pair at `26a78139`

This feature-enabled, candidate-only pair records the DNSCrypt lifecycle in
two isolated Linux network namespaces on the Rust 1.99.1 toolchain. The daemon
runtime and observer inputs bind to `26a7813901cc7a5cfb60c7aee5f1751df7561764`.
The build used locked offline Cargo inputs, one build job, disabled incremental
compilation and zero debug information.

Each daemon completed the same seven-phase rotation and held-reply schedule.
Across the pair, the reports contain 14 lifecycle samples, four synthetic peer
requests, four client replies and 24 process-attributed TCP/UDP listener
observations. The two runs used distinct daemon and observer processes and
distinct network namespaces; both reported identical payload and ownership
values. Listener attribution reads the daemon's socket inodes at the announced
loopback endpoint. The component-level DNSCrypt socket counter remains zero
because that protocol object does not own the listener sockets.

The [manifest](manifest.json) binds the two observations, build metadata,
capture controller and raw-log digests. Raw logs remain in the local ignored
`.reference` directory. The current-source verifier is
`tools/reference/verify_dnscrypt_resources.py`; focused synthetic controls are
in `tools/reference/test_dnscrypt_resources.py`.

The original server has no measured counterpart for these DNSCrypt owner
counters. This pair does not measure allocator or full heap residency,
performance, structural coverage or compatibility. Independent review and S01
acceptance remain open. Four preliminary build attempts stopped before an
observer ran because of target-directory permissions or available-space
constraints; only the two successful isolated runs are included in this pair.
