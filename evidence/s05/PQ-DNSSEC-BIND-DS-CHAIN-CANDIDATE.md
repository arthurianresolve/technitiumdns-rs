# BIND ML-DSA-44 RRsets through a signed parent DS

Case `S05-PQ-DNSSEC-001` (Q044). Candidate base
`db8a27ee0497bbde2056c1cf0f238c11173e13a5` plus the test and
standalone manifest change linked below. This is a local adapter-chain check,
not a live parent-authoritative or daemon-route result. Q044 and S05 remain
open.

The test reuses the reviewed synthetic BIND 9.21.28 DNSKEY and A wire
fixtures from [the authoritative-wire record](PQ-DNSSEC-BIND-WIRE-D314651.md).
Their SHA-256 digests are respectively
`31d937c25be02a3fd716817b3c16733669f58dcd75c1b7ffe44f2d9ee86aea74`
and `c13499a11d8932ec1c6800b118504d2a04e2cefb5b9f6e385be52c3912226e17`.
Only the public wire replies are included; BIND private keys remain outside
Git. A local Ed25519 root signs a DS for BIND's algorithm-18 KSK (tag 44831).
Hickory's validation handle has only the root trust anchor and receives the
signed root DNSKEY, parent DS, BIND DNSKEY and BIND A RRsets from a controlled
mock peer. The expected proof is fixed in the test, independently of the
candidate's reply.

| Parent DS | BIND A signature | A proof | Child DS queries |
|---|---|---|---:|
| Matches BIND KSK | Valid | Secure | 1 |
| Signed DS for an unrelated supported key | Valid | Bogus | 1 |
| Matches BIND KSK | Corrupted | Bogus | 1 |

The first standalone test build accidentally selected crates.io Hickory
Proto, which has no project-owned ML-DSA-44 patch, and returned Insecure for
the valid path. This was a test dependency mismatch. The vendored
`hickory-net/Cargo.toml` now patches crates.io to the local
`hickory-proto` source for standalone tests, matching the workspace patch.
With that correction, all 83 vendored tests pass under both
`dnssec-aws-lc-rs` and `dnssec-ring`, including all three chain dispositions.
The patch and test-only support crate do not alter the daemon's runtime
dependency set.

Regression: `vendor/hickory-net/src/dnssec/handle_tests.rs`.
Standalone test manifest: `vendor/hickory-net/Cargo.toml`. The already
committed BIND wire fixtures are in `vendor/hickory-proto/src/dnssec/testdata/`.
This establishes external BIND algorithm-18 signatures under a signed
parent-DS chain at the Hickory validation boundary. It does not establish a
live BIND parent zone or Rust daemon parent-DS route, mixed-algorithm
rollover, PowerDNS served-zone behavior, algorithm 19, pinned C# comparison
or independent review.
