# Current-source DNSSEC algorithm route rerun

Case `S05-PQ-DNSSEC-001` (Q044). Two fresh user/network namespace invocations
passed the 32-workload daemon trial at source `66f2fb9a577a15c495036b3676cab1726889f2bf`
with Rust 1.99.1 and locked offline dependencies. The committed
[typed summary](pq-dnssec-current-66f2fb9.json) is byte-identical across the
runs (SHA-256 `30243d3e05deb4a2d6221d4c804303a29bc71d0626205caec798f43ca34df9f6`).
Its 32 case rows also equal the earlier
[dual-chain candidate](pq-dnssec-dual-chain-63f278f.json) case rows; the
offline verifier pins that equality, source commit, crates tree and report
digest. This establishes unchanged typed outcomes after later resolver and
cache changes, not pinned-original ML-DSA-44 compatibility.

The trial covers valid and invalid classical algorithms 14 and 15,
ML-DSA-44 algorithm 18 DNSKEY and A signatures, expired and missing DNSKEY
proof, signed NODATA and NXDOMAIN, mixed classical/PQ and PQ-only DS chains,
unsupported algorithm 19, CD inspection, EDE, peer counts, and UDP truncation
with TCP retry for large signed answers. In the six dual-chain workloads, a
valid signature of either algorithm authenticates the A RRset; both bad leaf
signatures fail. A PQ-only DS cannot be bypassed by a classical DNSKEY
self-signature. This is the current **any-valid-signature** behavior; it does
not implement a require-PQ policy.

The two ignored raw runs are
`.reference/q044-dnssec-algorithm-runs/run-3414952-1797816818354976459/`
and `run-3415137-1797816829872552218/`, with distinct test PIDs `3414952`
and `3415137`. Both runs recorded loopback-only routes and distinct outer and
inner namespaces. The inner namespace inode was recycled across runs, so
distinct inode numbers are not claimed. Both used Cargo.lock SHA-256
`cd3277e90a543a50283061e3cda867e3532da5d5315282f66e2fe3deae85e736`.
The test, daemon and validation-peer binary SHA-256 values are in the typed
summary. Raw synthetic keys, peer traces and daemon logs remain ignored.

Reproduce after building the validation-enabled peer:

```sh
cargo +1.99.1 build --locked --offline \
  --manifest-path tools/resolver-spike/Cargo.toml --features validation
TDNS_SIGNED_PEER_BIN="$PWD/tools/resolver-spike/target/debug/tdns-resolver-spike" \
TDNS_OUTER_NETNS="$(readlink /proc/self/ns/net)" \
unshare --user --map-root-user --net -- sh -ec \
  'ip link set lo up; exec cargo +1.99.1 test --locked --offline \
    -p tdnsd --features tdns-resolver/fixture-roots \
    --test resolver_ecs_validation \
    s05_pq_dnssec_001_integrated_routes_cover_algorithms_14_through_19 \
    -- --ignored --nocapture'
```

Pinned BIND provenance, rollover transitions, PowerDNS served-zone checks,
additional independent algorithm-18 vectors, an authenticated-DS require-PQ policy,
algorithm-19 support and independent S05/S06 acceptance remain open. No
pinned C# ML-DSA-44 observation exists.
