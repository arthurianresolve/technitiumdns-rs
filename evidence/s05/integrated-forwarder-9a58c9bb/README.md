# Integrated forwarder replay after the S05-A resolver changes

**The integrated-forwarder check passes for the runtime at `65210f39`.**
The [verifier](../../../tools/reference/verify_integrated_forwarder.py)
requires every measured runtime tree to match the current checkout. The
older guard compared HEAD to `68700e9a` even after the explicit-forwarder
replay at `056dcffc`. That replay covered only cache eviction, backoff and
sharing. This refresh adds signed forwarding with a co-hosted authority,
scoped denials and the full signed encrypted ECS matrix.

The default evidence command now checks this group first. On 24 December
2026 it passed this group and then rejected the S03 inventory at `1773846f`.
The separately recorded resolver campaigns, DNSSEC comparator builds, DoQ
operating profiles and UDP port reuse retain their own source checks.
S03, S05 and S06 remain open. No independent approval, timing qualification
or structural coverage credit follows.

## Sources and controls

The [build record](build.json) binds compiler outputs, fixtures, collector
inputs and executable roles. Release and fixture-root builds started at
`65210f39`. The UDP and encrypted ECS captures used `9a58c9bb`. The signed
authority replay used `eb62ec7f`. All three have identical complete daemon
runtime objects. The standalone validation peer initially failed locked
resolution. The only lock correction added the existing tdns-config edge
to tdns-transport in tools/resolver-spike/Cargo.lock. No package version
changed. The verifier checks the peer tree and lock separately.

The default release, fixture-root and denial observer builds each compiled
all 12 repository and vendor targets from scratch. Save the default release
executable before the integration test build replaces it. The fixture-root
daemon rebuilt by the signed ECS harness had exactly the same digest as the
one used in the two authority runs. The two observers used distinct daemon
images and disposable worktrees. Only synthetic summaries are retained.
The first denial replay was rejected because its executable was outside
the required capture directory. Both accepted repetitions used the same
release image copied under the checked directory.

## Results

| Scope | Observation |
|---|---|
| [Explicit A](run-a.json) and [B](run-b.json) | Each repeated four alternating FIFO/SIEVE pairs and two seven-step schedules. Pressure generated 736 versus zero hot peer queries and 1,024 unique fills each. Backoff saved one repeat send. All 56 release forwarding tests passed, including four sharing cases. |
| [Integrated A](integrated-a.json) and [B](integrated-b.json) | Each matched all 109 ordered results from the archived schedule, with 47 distinct authority controls, 33 route rows, 40 stale reads, four proof controls and 32 pending signature differences. |
| [TTL-zero comparison](comparison.json) and [cache](cache.json) | Two release and two observer daemons checked NXDOMAIN and NODATA. Sixteen publications confirmed removal of the covering entry and retention of the disjoint entry. The 18 client ECS, peer DO and TTL differences remain visible. |
| Signed ECS over [DoT](ecs-dot-overlap.json) and [DoH](ecs-doh-overlap.json) | Both transports repeated IPv4 and IPv6 overlap, exact and zero-cap schedules with two views. The 64 daemons produced 512 replies and 256 observed cache selections. Per-source query counts were 16, 24 and 8 respectively. |

The checker rejects repeated process IDs across all 162 recorded authority,
ECS and denial daemons. Explicit-forwarder process IDs were outside this
count. Frozen Technitium comparisons and Rust regression traces have separate
roles. The [compatibility register](../../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
retains the unresolved differences.

## Reproduction

Run the offline checks from the repository root with full Git history.

```sh
python3 -B tools/reference/verify_integrated_forwarder.py
PYTHONPATH=tools/reference python3 -m unittest test_integrated_forwarder test_forwarder_trials_refresh test_s05_gap_evidence test_signed_ecs_overlap
python3 -u tools/reference/verify_evidence.py
```

For fresh observations use a clean checkout, new empty Cargo targets and
Linux loopback-only namespaces. Use Rust 1.99.1 with locked offline builds,
CARGO_INCREMENTAL=0 and CARGO_PROFILE_DEV_DEBUG=0 for development builds.
Keep JSON compiler streams and raw outputs under ignored storage. The
[explicit-forwarder procedure](../ETCHDNS-FORWARDING.md#release-replay-at-056dcffc)
uses the default release binary. Run the entire forwarding_config integration
test executable with one test thread. For the other schedules use the following
collectors.

- Build tdnsd with tdns-resolver/fixture-roots and the standalone resolver-spike
  peer with validation. Run [replay_s05_integrated.py](../../../tools/reference/replay_s05_integrated.py)
  twice with the two executable paths and separate --output files, each
  inside a fresh namespace with loopback up.
- Run [replay_signed_ecs_overlap.py](../../../tools/reference/replay_signed_ecs_overlap.py)
  with --matrix, dnspython 2.9.2, cryptography 51.0.1 and h2 4.3.0. It builds
  both roles and isolates each trial. Preserve the six records separately.
- Copy the release image into .reference/native-ecs-zero-denial-runs under
  a fresh capture directory. Follow the [paired collector](../../../tools/reference/capture_native_ecs_zero_denial.sh)
  from the namespace setup onward, then use --export. Run
  [observe_cache.py](../../../tools/reference/observe_cache.py) with --instrument
  in a clean disposable checkout, build once and run it with each stock
  record in a fresh namespace. Keep the two observation objects in order.
  Keep raw packets outside Git.
