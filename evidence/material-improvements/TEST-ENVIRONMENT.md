# Socket-safe workspace test environment

`S01-EVIDENCE-001` supports the `S06-PUBLISH-001/002` control-socket
regression. A long inherited temporary directory made the canonical socket
path exceed Linux's Unix-domain socket limit. The daemon correctly rejected
the path; the test setup failed before its intended assertions.

[`run_workspace_tests.py`](../../tools/run_workspace_tests.py) runs
`cargo +1.99.1 test --locked --offline`, selecting the workspace by default.
It creates a private directory under `/var/tmp`, probes the canonical socket
path with the maximum process-ID width, and sets TMPDIR, TMP and TEMP only
for the child. Caller Cargo settings and host defaults remain unchanged.
The directory is removed after success or a reported child failure. A short
symlink was excluded because authority state canonicalizes its path.

The primary CI workspace test step and root README use this runner. Three
Python tests exercise a deep checkout and long inherited TMPDIR with a real
canonical Unix socket, caller-file preservation, private permissions,
targeted arguments, nonzero exit propagation, signals and cleanup.

The original failing Rust control-socket test passed through the runner
with the same long inherited TMPDIR. The full workspace then passed:
**1,126 tests, zero failures, 16 explicitly ignored**. Build and clippy also
passed on the same full Rust crate tree. The
[verification record](workspace-test-environment.json) retains source and
log digests. Raw logs remain in ignored storage. The standalone runner
regressions passed separately. These checks do not approve a deviation,
accept a slice or grant structural coverage credit.

```sh
python3 -B -m unittest discover -s tools -p 'test_workspace_runner.py'
python3 -B tools/run_workspace_tests.py
python3 -B tools/run_workspace_tests.py -- -p tdnsd --bin tdnsd authority_control::tests::private_control_preserves_existing_files_and_removes_its_socket_on_shutdown -- --exact
```
