# Integrated ML-DSA-44 DNSSEC candidate replay

Case: `S05-PQ-DNSSEC-001`. The source-bound daemon replay passed twice in
separate loopback-only network namespaces. This is candidate evidence, not S05
acceptance or production PQ readiness.

## Provenance

- Source: `3b8fdccae666257409bb704ee2f00c970ccebc7c`
- Rust: `rustc 1.99.1 (58cf8f9c3 2026-10-13)`
- Cargo lock SHA-256: `e07d71f59ad53efbbd9cadfbe042c1b6c9bef0a71857d28ec958c028873a5689`
- Daemon binary SHA-256: `26ebd0158b755ae2b8c1f52fb8db5cc2c4405b0c418ea2e8fbb5e7dc33ae2edd`
- Validation peer binary SHA-256: `76dfb66ad9b5bf17587ad62d5103e13f7664e772f786d2e561003ccdfe3e2b7a`
- Test binary SHA-256: `fa7d21505e73c2dc2c91bad62d9478468d91021faf78c373b4d31dd8c09ece41`
- Run directories: `.reference/q044-dnssec-algorithm-runs/run-2278093-1797795596191662409/` and `.reference/q044-dnssec-algorithm-runs/run-2278367-1797795609030974241/` (ignored, not committed)

Each invocation used `unshare --user --map-root-user --net`, brought up loopback
only, and ran the ignored `s05_pq_dnssec_001_integrated_routes_cover_algorithms_14_through_19`
test with `--locked --offline`.

## Observations

Both runs passed all 16 workload cases with checked and CD client queries:
valid algorithms 14, 15 and 18; bogus algorithm 18; unsupported-only DS 16–19;
mixed supported algorithm-15 DS plus each of 16–19; and unsupported RRSIGs
16–19.

The valid ML-DSA-44 chain returned A and RRSIG with AD set. Its oversized
response produced UDP truncation and the test retried over TCP. The corrupted
algorithm-18 signature returned SERVFAIL with EDE 6 for checked clients; CD
clients could inspect the returned bogus signed data with AD clear. The
separate algorithm-18 DS case is a mismatched supported DS and returned
bogus, not insecure. A mixed classical/PQ DS set validated through the valid
classical entry.
Algorithm 19 remained unsupported.

The loopback peer now limits UDP responses to the advertised payload and
serves length-prefixed TCP on the same endpoint. Algorithm-18 response paths
used 10 peer requests including fallback; ordinary control cases used 8.

## Remaining gates

Independent BIND and PowerDNS DNSKEY/RRSIG vector interoperability, expired
DNSKEY/RRSIG cases, signed denial proofs, dual-chain controls, and a separately
reviewed authenticated-DS downgrade policy remain open. Keep algorithm 19
separate and unsupported. This replay does not establish DNSSEC signing,
rollover, release capability, production readiness, or S05 acceptance.

Later source `fc8a9ac` covered expired DNSKEY/RRSIG and signed denial, and
corrected a DNSKEY RRset validation flaw. See the
[current candidate record](PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md). The
remaining-gates list above describes this historical replay.

## Refresh after native TLS policy integration

The same 16-workload replay passed twice at `1dae11e`, with identical summaries.
See [current source and binary provenance](NATIVE-TLS-AND-S05-REFRESH-1DAE11E.md#signed-ecs-and-algorithm-checks).
The earlier `3b8fdcc` observations above remain historical.
