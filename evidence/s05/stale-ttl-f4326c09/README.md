# Current-source signed stale TTL replay

The [signed report](signed.json.gz) replays the frozen signed A, AAAA, NSEC
and NSEC3 expiry and recovery profiles in both orders. It used 20 fresh daemon
processes and recorded 160 client replies and 196 physical upstream queries.
All rows pass the current strict verifier for signature windows, response
flags, TTLs, denial proofs, peer work and recovery. The daemon build is the
source-bound [00567608 receipt](../denial-corpus-00567608/build.json), whose
runtime fingerprint matches the current Rust runtime.

This cohort requalifies the signed TTL schedule at source commit
`f4326c095fdaac34a860478bf3ecb820a867094a`. The earlier
[bc39de29 report](../stale-ttl-bc39de29/signed.json.gz) remains a historical
archive and does not supply current-source credit. Q027 disposition, the
other S05 stale and recovery routes, independent review and slice acceptance
remain open.

Reproduce from the recorded source commit with the verified binary and
project-owned capture environment:

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn .reference/verify-venv/bin/python -B \
  tools/reference/capture_signed_stale_ttl.py \
  --binary .reference/current-source-00567608-build/tdnsd \
  --output .reference/q027-signed-stale-current-f4326c09
```

Raw per-process logs remain under ignored `.reference/`.
