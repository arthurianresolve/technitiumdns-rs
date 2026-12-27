# Default-feature cache and UDP replay at `06127c1f`

These results predate the resource reporting changes at `0dc9aa56`.
Run the offline checks in a detached checkout of `d0ce118c` to use the
matching runtime and verifiers. Current-source credit requires a new capture.

The [13 schedules](schedules.json.gz) ran twice per executable in isolated
loopback namespaces on VM108. All 52 runs agreed across 72 daemon processes.
The observer recorded 108 cache snapshots. Each schedule rejected missing
observations, truncation and inconsistent entry, scope and byte counts.
The [original schedule descriptions](../cache-state/README.md#direct-native-cache-observations)
and pinned Technitium expectations still apply. The
[fixture-root run](../cache-state-5d958d51/report.json) has a separate build.

## Literal UDP source-port reuse

For `S05-SHARING-002`, [stock A](udp-reuse-stock-a.json),
[stock B](udp-reuse-stock-b.json), [observer A](udp-reuse-observer-a.json)
and [observer B](udp-reuse-observer-b.json) each ran two fresh daemons.
The peer completed an earlier question, observed the same source port
with a different transaction ID, then injected either the complete old
reply or its three-byte and one-byte prefixes. The two-port range applied
only inside each test namespace.

All eight clients stayed pending during the 100 ms hold. There were no
retries. Each client received `192.0.2.2` with TTL 60 after the correct reply
and read the same answer warm without extra peer work. The 15 observer
snapshots showed no failure entries. The warm selection matched the new
question. The differences in `S05-UDP-STALE-ID` and
`S05-UDP-STALE-MALFORMED` remain [pending](../COMPATIBILITY-ADJUDICATION.md).

## Reproduction and exclusions

Build the stock daemon in a clean worktree at `06127c1f`. Instrument a
second detached worktree at that commit with
`python3 -B tools/reference/observe_s05_cache.py --instrument`. Use a
separate empty Cargo target directory for each build. The first attempt
shared a target, produced identical executable hashes and emitted no
observer snapshots. The identity guard rejected it. Both affected observer
captures were discarded and repeated with a separate target.

Use `cargo +1.99.1 build --locked --offline -p tdnsd` with
`CARGO_INCREMENTAL=0` and `CARGO_PROFILE_DEV_DEBUG=0`. Keep the executables
in the capture directory as `stock` and `observer`. Run
[the collector](../../../tools/reference/capture_s05_cache_evidence.py)
with `--stock`, `--observer`, `--observer-source` and `--output` pointing
to those files, the instrumented checkout and the capture directory.
For each role and repeat, run [the UDP trial](../../../tools/reference/replay_udp_port_reuse.py)
with the parent namespace ID and a fresh observation path.

```sh
export TDNS_REUSE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
for role in stock observer; do
  for repeat in a b; do
    out="$WORK/udp-reuse-$role-$repeat"
    TDNS_SYNTHETIC_CACHE_OBSERVATIONS="$out.jsonl" unshare -Urn sh -ec \
      'ip link set lo up && exec "$@"' udp python3 -B \
      tools/reference/replay_udp_port_reuse.py "$WORK/$role" --output "$out.json"
  done
done
```

From the checkout containing the exporter, run
`python3 -B tools/reference/export_default_cache.py "$WORK" --output "$NEW"`
and repeat with `--audit "$NEW"`. The audit reconstructed the submitted
reports from the local capture directory. Only packet digests, typed fields
and synthetic observations are published. Run
`python3 -B tools/reference/verify_s05_gap_evidence.py` for offline replay,
including the historical regressions and the [signed authority controls](../integrated-forwarder-06127c1f/README.md).
Independent review and integrated acceptance remain open.
