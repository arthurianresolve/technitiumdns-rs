# Current-source signed denial bounds

The [bounds report](bounds.json.gz) replays the frozen 36-profile signed
denial schedule in forward and reverse order against the current-source Rust
daemon. It records 72 fresh processes, 192 client replies, 584 physical
upstream queries and 66 independent trust anchors. The strict verifier checks
signature inception, expiration and original-TTL boundaries, NSEC/NSEC3
proof shape, response flags, cache state and peer work. The daemon build is
the shared source-bound [00567608 receipt](../denial-corpus-00567608/build.json).

The capture is bound to source commit
`a5d659c3a8c472005ff78ebc1a44d038d279ea2b`. The earlier
[ee75756b report](../denial-corpus-ee75756b/bounds.json.gz) remains a
historical archive and does not qualify the current runtime. Q040's policy
disposition, remaining denial scope, independent review and slice acceptance
remain open.

Reproduce from the recorded source commit with the verified binary and
project-owned capture environment:

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn .reference/verify-venv/bin/python -B \
  tools/reference/capture_denial_bounds.py \
  --binary .reference/current-source-00567608-build/tdnsd \
  --output .reference/q040-denial-bounds-current-a5d659c3
```

Raw per-process logs remain under ignored `.reference/`.
