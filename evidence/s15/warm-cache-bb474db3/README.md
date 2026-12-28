# S15 two-view warm-cache check at `bb474db3`

This current-source UDP run exercises the two-view `S15-IO-001` peer gate on
candidate `bb474db3a5db6d624380aeb921e84fd0033071db`. The Rust 1.99.1 locked
release build and checker identities are recorded in
[`build-environment.json`](build-environment.json).

[`run-a.json`](run-a.json) and [`run-b.json`](run-b.json) each contain four
rows: positive and NXDOMAIN answers through two client-selected views. Every
row verifies 100 timed replies. Each sample records its query ID, elapsed time,
remaining TTL, view, transport, executable digest and snapshots of both
controlled peers. All timed peer deltas are zero in both runs.

[`negative-control.txt`](negative-control.txt) records the injected query
control. The checker rejected the run at sample 50 when the `view-a` positive
peer count changed from one to two.

The release daemon used Rust 1.99.1 and the locked release profile. Its SHA-256
is `13283300e4b10825c6a60465b7d807c424b798e19349061daf6f88b9e2d77c5d`; the
checker SHA-256 is
`44603cf773bfdbba5a9118a4ce2f8ec8196120edb24801178d5d5db426c80697`.
Each invocation used a fresh user-mapped, loopback-only network namespace on a
shared Linux host. The timings are descriptive and have no predeclared
threshold; they do not establish a speedup or general capacity claim.

This evidence covers UDP clients and UDP forwarders in two views. It does not
cover TCP, DoT, DoH/2 or DoQ. Independent review and S15/Q042 acceptance remain
open.

Reproduce the two positive runs and the injected-peer control with:

```sh
cargo +1.99.1 build --release --locked -p tdnsd
unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  python3 -B tools/perf/check_warm_cache.py target/release/tdnsd --queries 100
'
unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  python3 -B tools/perf/check_warm_cache.py target/release/tdnsd --queries 100 --inject-peer-query
'
```

Validate the retained positive reports and checker regressions with:

```sh
PYTHONPATH=tools/perf python3 -B -m unittest -v test_operational_trials
```

The recorded run outputs were also passed through
`run_operational_trials.warm_cache_report` with the candidate commit, daemon
digest and checker digest from each report. Both reports passed all four row
checks and all 400 sample checks.
