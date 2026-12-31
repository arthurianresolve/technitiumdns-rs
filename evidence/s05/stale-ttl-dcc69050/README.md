# Current-source unsigned stale TTL and recovery replay

The [report](report.json.gz) replays the frozen Q027 schedule against distinct
source-bound stock and cache-observer daemon builds. It covers both reporting
modes, all four failure/refresh scenarios, TTL omission/zero/custom/range
controls, and recovery around the retry deadline. The run produced 72 fresh
processes, 240 client replies and 156 cache snapshots. It compares 108 pinned
original/Rust reply phases and retains all 36 measured differences. The
current-source [build receipt](builds.json) binds the stock binary to the
`00567608` runtime and the observer to its exact cache instrumentation overlay.

Raw trial logs remain in ignored `.reference/`. The prior `c76eb208` report
remains an archive and does not qualify this runtime. Q027's broader transport
and view coverage, policy dispositions and independent review remain open.

Reproduce the matrix with the recorded stock and observer builds:

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn .reference/verify-venv/bin/python -B \
  tools/reference/capture_stale_ttl.py \
  --stock .reference/current-source-00567608-build/tdnsd \
  --observer .reference/q027-stale-ttl-dcc69050/observer/tdnsd \
  --output .reference/q027-stale-ttl-dcc69050/capture
```

The observer was compiled from the same pinned runtime after applying the
project-owned `observe_s05_cache.py` overlay. Both executable digests and its
overlay digest are in the build receipt.
