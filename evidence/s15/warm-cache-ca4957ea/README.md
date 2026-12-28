# S15 two-view warm-cache check

This synthetic loopback run exercises `S15-IO-001` on the runtime candidate
identified as `ca4957eae882af8ac6af8da1afbd459b8d0e97e1`.

[`run-a.json`](run-a.json) and [`run-b.json`](run-b.json) record four rows
each: positive and negative answers through each of two source-selected UDP
views. Each row contains 100 verified replies. Both controlled peer counters
remained unchanged around every timed reply. Both reports pin the candidate
commit, daemon digest and harness digest. [`build-environment.json`](build-environment.json)
records the locked release build and shared-host diagnostic scope.

[`negative-control.stderr.txt`](negative-control.stderr.txt) records the
intentional peer-query injection. The harness rejected it when the view-a
positive peer count changed from one to two.

Both reports pass `warm_cache_report` with their recorded daemon and candidate
identities and the current harness digest. This is scoped cache-reuse evidence
for synthetic UDP traffic. It does not establish a Technitium comparison,
production performance, MC/DC coverage or S15/Q042 acceptance.

## Run detail

The release daemon used Rust 1.99.1 and the locked release profile. Its
SHA-256 is
`13283300e4b10825c6a60465b7d807c424b798e19349061daf6f88b9e2d77c5d`; the
checker SHA-256 is
`44603cf773bfdbba5a9118a4ce2f8ec8196120edb24801178d5d5db426c80697`.
The full host, build and dirty-state record is
[build-environment.json](build-environment.json), environment ID
`abee637732e243da4aaadeb68abd1e9ac07bbcb5212b1ed37dda0616e1d9208e`.
It records Linux `6.12.122+deb13-cloud-amd64`, x86-64, an AMD Ryzen 7 5800U,
eight logical CPUs and a shared worktree with 44 status entries. The run
outputs and exact source digests are retained in [run-a.json](run-a.json),
[run-b.json](run-b.json) and
[negative-control.stderr.txt](negative-control.stderr.txt).

| View / answer | Run A total ms | Run B total ms | Median µs, A / B | p95 µs, A / B | TTL | Peer delta |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| view-a / positive | 9.76 | 11.73 | 93.5 / 115.6 | 128.9 / 138.9 | 60 | 0 |
| view-a / NXDOMAIN | 9.56 | 10.75 | 84.5 / 105.9 | 127.0 / 135.9 | 60 | 0 |
| view-b / positive | 9.47 | 11.04 | 85.5 / 99.5 | 148.3 / 175.2 | 60 | 0 |
| view-b / NXDOMAIN | 11.35 | 9.32 | 109.7 / 86.9 | 143.3 / 111.5 | 60 | 0 |

Each row contains 100 samples. Both runs completed each timed interval within
the integer-TTL window, so the recorded remaining TTL stayed at 60. These
timings are descriptive and have no predeclared threshold; they do not support
a speedup or general capacity claim. This check covers UDP clients and UDP
forwarders in two views. TCP, DoT, DoH/2 and DoQ still need the same per-view
peer gate.

Reproduce the positive run and injected-peer negative control in separate
fresh loopback-only namespaces:

```sh
target_dir=${CARGO_TARGET_DIR:-target}
cargo +1.99.1 build --release --locked -p tdnsd --target-dir "$target_dir"
unshare --user --map-root-user --net -- sh -ec '
ip link set lo up
python3 -B tools/perf/check_warm_cache.py "$1" --queries 100
' sh "$target_dir/release/tdnsd"
unshare --user --map-root-user --net -- sh -ec '
ip link set lo up
python3 -B tools/perf/check_warm_cache.py "$1" --queries 100 --inject-peer-query
' sh "$target_dir/release/tdnsd"
```

An early harness attempt omitted `tempfile` and failed before starting the
daemon. A second attempt bound clients to peer addresses instead of the two
configured client prefixes and received SERVFAIL without any peer request.
Neither is counted as a run; the final configuration uses peers `127.0.0.11`
and `127.0.0.12`, and clients `127.0.0.2` and `127.0.0.3`.
