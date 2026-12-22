# S15-IO-001 · Warm-cache peer-query gate

The [development-only daemon check](../../tools/perf/check_warm_cache.py) primes one positive A response and one NXDOMAIN with SOA from a deterministic loopback UDP peer. It verifies both client answers, then times 100 warm queries for **each** answer type in separate rows. The peer counts each received query independently. A timed peer-query delta other than zero rejects the run. The check is included in [full performance collection](../../tools/perf/collect.sh).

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
