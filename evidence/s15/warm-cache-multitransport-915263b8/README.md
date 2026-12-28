# S15 two-view warm-cache transport campaign at `915263b8`

This current-source `S15-IO-001` campaign extends the UDP-only gate to TCP,
DoT, DoH/2 and DoQ. The locked Rust 1.99.1 release daemon is bound by the
candidate, lockfile and executable identities in
[`build-environment.json`](build-environment.json).

[`run-a.json`](run-a.json) and [`run-b.json`](run-b.json) are separate
loopback-only network-namespace executions. Each has 16 rows: four transports,
two source-selected views and positive plus NXDOMAIN answers. Each row verifies
100 timed replies, for 1,600 samples per run. Every sample retains the query
ID, elapsed time, remaining TTL, selected view, transport, executable digest
and snapshots of both controlled peers. DoQ uses the protocol-required zero
query ID. Both reports record one peer warm-up per view and name, then zero
peer-count changes during every timed interval and at every row boundary.

[`negative-control.txt`](negative-control.txt) records the injected-query
control. The extra peer query at sample 50 was detected by the TCP per-sample
gate: the `view-a` positive peer count changed from one to two, and the runner
exited with an error. Each positive run independently passed the report
verifier against candidate `915263b8` and the retained release daemon.

The campaign records timings without a baseline or a declared threshold. It
does not establish a speedup, capacity limit or representative-load result.
The earlier [two-view UDP gate](../warm-cache-bb474db3/README.md) remains the
UDP evidence; its daemon digest matches this campaign's daemon digest and no
Rust runtime source changed between `bb474db3` and `915263b8`. Independent
review, Q042 and S15 acceptance remain open.

Reproduce the two positive runs from candidate `915263b8` with:

```sh
cargo +1.99.1 build --release --locked -p tdnsd
unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  .reference/doq-views-current/venv/bin/python tools/perf/check_warm_cache_transports.py target/release/tdnsd --queries 100
'
unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  .reference/doq-views-current/venv/bin/python tools/perf/check_warm_cache_transports.py target/release/tdnsd --queries 100
'
```

The Python path is intentionally used without resolving its venv symlink so
the pinned `aioquic` dependency remains available for DoQ. Run the injected
control with `--inject-peer-query`; it must fail at the per-sample peer check.
The current-source report verifier and regression tests are:

```sh
python3 -B tools/perf/verify_warm_cache_transports.py evidence/s15/warm-cache-multitransport-915263b8/run-a.json target/release/tdnsd
python3 -B tools/perf/verify_warm_cache_transports.py evidence/s15/warm-cache-multitransport-915263b8/run-b.json target/release/tdnsd
PYTHONPATH=tools/perf python3 -B -m unittest -v test_warm_cache_transports
```
