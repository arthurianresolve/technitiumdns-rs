# S15-IO-001 · Warm-cache peer-query gate

The [development-only daemon check](../../tools/perf/check_warm_cache.py) uses a deterministic UDP peer and checks peer counts around every timed query. The current two-view version binds separate client source prefixes and routes them to separate peers; it verifies a positive A and an NXDOMAIN with SOA in each view, then times 100 warm UDP reads for each answer type. Both peers are observed on every sample so a cross-view route cannot hide a request. Each sample records its query ID, elapsed time, returned TTL, view, transport, executable digest and peer snapshots. The [full performance collector](../../tools/perf/collect.sh) rejects a mismatched candidate/checker identity, missing view/answer row, nonconsecutive or reused ID, increasing TTL, or any peer-count change.

The initial candidate was tested against `dev` at `4bf9c1691294a3b3baa6987dd7773acdc1bbb058`. The isolated locked Rust 1.99.1 release collection recorded 100 verified replies and zero timed peer queries for each answer type. The positive row took 8.12 ms and the NXDOMAIN row 8.82 ms in that diagnostic. The full workload also recorded 128 verified negative warm replies with zero peer queries. After rebasing onto `c6810ee526a411dea599d926408bd8e7c399aa30`, the release daemon (`78a05211f76a273e8733eafb13084e8c4b24e87023e8b3e45e06b7775429b567` SHA-256) again returned 100 verified positive and 100 verified negative warm replies with zero additional peer queries; the rows took 7.16 ms and 8.20 ms. The full locked Rust 1.99.1 release workspace suite passed on that rebased candidate. A standalone negative control exited nonzero when one timed peer query was injected. The original report is an untracked local diagnostic. The timings apply only to the recorded environment.

## Release daemon check at `bee5a1e`

Two isolated runs used the Rust 1.99.1 release binary with SHA-256
`9afb87dee0e01c364842ba7dfa0db9c3493ac34cc0a7ddb190ab6e80fe289a96`.
Each run verified 100 positive and 100 negative warm replies. The peer
counts for both names stayed at one after priming. The injected query
increased the positive count from one to two and the check failed at the
peer-count assertion. These observations cover peer work only.

To repeat the peer-count check on Linux, build a locked release daemon and run
the following commands from the repository root. Each invocation uses a fresh
loopback-only network namespace.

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

The first invocation must report unchanged peer counts for both rows. The
second must fail specifically because a timed query reached the peer.

For an S15 acceptance review, retain the release binary digest, two independent runs, observed answer and TTL projections, timing environment, peer counts, and the negative control. Keep positive and negative rows separate in the full workload report.

## Current two-view UDP peer gate at `ca4957ea`

The [current-source evidence](warm-cache-ca4957ea/README.md) contains two
fresh isolated runs. Each run verified 100 positive and 100 negative warm
answers in both `view-a` and `view-b`, for 400 timed replies per run. Each
view's peer stayed at one request for each name, and all samples retained TTL
60. The validator binds candidate commit
`ca4957eae882af8ac6af8da1afbd459b8d0e97e1`, daemon SHA-256
`13283300e4b10825c6a60465b7d807c424b798e19349061daf6f88b9e2d77c5d`, and
checker SHA-256
`44603cf773bfdbba5a9118a4ce2f8ec8196120edb24801178d5d5db426c80697`.
The injected peer query was rejected at sample 50 when the `view-a` positive
counter changed from one to two.

This refresh covers UDP on both the client and forwarding sides. The same
per-view check has not yet been run for TCP, DoT, DoH/2 or DoQ. Existing
transport-specific S15 observations exercise other workloads and do not
replace these per-sample peer checks. The transport extension, independent
review and S15 acceptance remain open.

## Current-source two-view UDP refresh at `bb474db3`

The [current-source evidence](warm-cache-bb474db3/README.md) rebuilds the
locked release daemon on `bb474db3a5db6d624380aeb921e84fd0033071db` and runs
the two-view UDP gate twice in fresh loopback-only namespaces. Each run
verified 100 positive and 100 NXDOMAIN answers in each view, for 400 timed
reads. Per-sample TTL, query ID, executable identity and both peer snapshots
were retained; peer counts did not change during any timed row. The injected
peer query was rejected at sample 50 when the `view-a` positive peer count
rose from one to two.

This refresh makes the UDP portion current for the reconciled runtime. It does
not cover TCP, DoT, DoH/2 or DoQ clients, and it makes no latency or capacity
claim. Independent review and `S15-IO-001` acceptance remain open.
