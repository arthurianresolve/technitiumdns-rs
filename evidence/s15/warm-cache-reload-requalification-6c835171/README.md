# MI-068 current-source transport requalification at `6c835171`

This reruns the two-view `S15-IO-001` warm-cache checks after the daemon
dispatcher began loading immutable policy snapshots through a watch channel.
It binds the source commit, locked release daemon and current checker in
[`build-environment.json`](build-environment.json). The daemon SHA-256 is
`8ec45fe33ff3305b982ec9d2aa8f7f8ee68f51615e95526a900f6075d42cfc9a`.

[`run-a.json`](run-a.json) and [`run-b.json`](run-b.json) are separate
loopback-only network namespace runs. Each has 16 rows: TCP, DoT, DoH/2 and
DoQ across two source-selected views and positive A plus NXDOMAIN answers.
Every row retains 100 timed samples. Each sample records the query ID, elapsed
time, remaining TTL, view, transport, executable identity and both controlled
peer snapshots. Both reports contain 1,600 samples and zero changes in peer
counters at every timed sample and row boundary. The two positive runs exited
successfully and passed the current-source verifier.

The injected peer-query control is retained in
[`negative-control.stderr`](negative-control.stderr) and
[`negative-control.status`](negative-control.status). It exited 1 when the
TCP/view-a/positive row observed an additional peer request at sample 50.
The zero-byte `negative-control.stdout`, `run-a.stderr` and `run-b.stderr`
files are intentional captured streams: the negative control wrote its
expected diagnostic to stderr, and both successful runs emitted no stderr.

Reproduce the two positive runs with Rust 1.99.1 and the pinned DoQ client
environment:

```sh
cd /var/tmp/tdns-mi067-candidate
CARGO_TARGET_DIR=/var/tmp/tdns-mi067-target-candidate cargo +1.99.1 build --release --locked --offline -p tdnsd
unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  /home/developer/technitiumdns-rs/.reference/doq-views-current/venv/bin/python tools/perf/check_warm_cache_transports.py /var/tmp/tdns-mi067-target-candidate/release/tdnsd --queries 100
'
```

Run the command twice in independent namespaces. The report verifier and its
five mutation controls passed:

```sh
cd /home/developer/technitiumdns-rs
python3 -B tools/perf/verify_warm_cache_transports.py \
  evidence/s15/warm-cache-reload-requalification-6c835171/run-a.json \
  /var/tmp/tdns-mi067-target-candidate/release/tdnsd \
  --candidate 6c83517115af1268effa22ffaddcda0b57b71001
python3 -B tools/perf/verify_warm_cache_transports.py \
  evidence/s15/warm-cache-reload-requalification-6c835171/run-b.json \
  /var/tmp/tdns-mi067-target-candidate/release/tdnsd \
  --candidate 6c83517115af1268effa22ffaddcda0b57b71001
PYTHONPATH=tools/perf python3 -B -m unittest -v test_warm_cache_transports
```

The report verifier requires the matching daemon digest in the environment
record. A different build artifact is rejected, even when it comes from the
same source commit.

This checks cache reuse for the tested loopback transports and views. It has no
latency baseline or declared threshold, so it makes no speedup or capacity
claim. Independent review, Q042 target-host load qualification and S15
acceptance remain open. The earlier [`915263b8` campaign](../warm-cache-multitransport-915263b8/README.md)
remains preserved with its original scope and identity.
