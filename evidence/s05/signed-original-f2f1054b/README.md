# Current-source signed Q027 and Q040 replay

The [signed-original report](report.json.gz), [signed-shape report](shapes.json.gz)
and [reporting-off integrated bounds](integrated.json.gz) requalify the frozen
reference schedules against the source-bound `00567608` Rust daemon build.
They cover 254 original-reference processes and 634 replies, eight shape and
candidate processes with 64 replies, and 72 reporting-off processes with 192
replies plus 192 same-client local-authority controls. The original schedule
records 1,526 upstream queries; the shape schedule records 72; integrated
bounds records 584. The strict checkers also reconcile signatures, denial
proofs, expiry boundaries, resource snapshots, upstream work and independent
process identities.

This cohort is bound to source commit
`f2f1054b1dcc8cbd496f703cf04d5d6637013d17`. Its three preceding reports remain
historical archives; they cannot qualify current-source behavior. The capture
uses the pinned original DNS server and library revisions, the private local
reference SDK, fresh synthetic keys and isolated loopback peers. Raw reference
build outputs and process logs remain under ignored `.reference/`.

Reproduce the captures from the recorded commit with the verified current
daemon:

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn .reference/verify-venv/bin/python -B \
  tools/reference/capture_signed_original.py \
  --private .reference --output .reference/signed-original-f2f1054b
unshare -Urn .reference/verify-venv/bin/python -B \
  tools/reference/capture_signed_shapes.py \
  --private .reference --binary .reference/current-source-00567608-build/tdnsd \
  --output .reference/signed-shapes-f2f1054b
unshare -Urn .reference/verify-venv/bin/python -B \
  tools/reference/capture_integrated_bounds.py \
  --binary .reference/current-source-00567608-build/tdnsd \
  --output .reference/integrated-bounds-f2f1054b
```

Q027 and Q040 dispositions, compatibility review, remaining scope questions
and slice acceptance remain open. These reports establish current-source
observations only; they do not approve recorded differences.
