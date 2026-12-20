# ML-DSA-44 DNSSEC verifier candidate

Case: `S05-PQ-DNSSEC-001`. Hickory crypto, adapter and isolated daemon-route
tests pass. Independent interoperability and other Q044 gates remain open.
This record documents candidate capability only and does not accept S05 or Q044.

## Implementation

The workspace patches Hickory `hickory-proto` 0.26.4 at upstream commit
`12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa`. Algorithm 18 is parsed as
`MLDSA44`, included in the supported-algorithm bitmap, decoded from its fixed
1,312-byte DNSKEY public key and verified against its fixed 2,420-byte FIPS 204
signature using RustCrypto `ml-dsa` 0.1.3. Algorithm 19 remains unknown. The
patch adds verification only; DNSSEC key generation, signing, MTL proof
handling, PQ downgrade policy and production capability reporting are not
implemented.

## Evidence available

- Hickory unit suite with the DNSSEC AWS-LC feature: 325 passed in the full workspace run. The added test
  signs and verifies a deterministic ML-DSA-44 message, rejects a changed
  message and corrupted signature, and rejects malformed key and signature
  lengths.
- Resolver adapter tests: algorithm 18 validates a signed chain and rejects a
  corrupted signature. Existing algorithm 14 and 15 valid/bogus tests still
  pass. Unsupported-only and mixed DS behavior and unsupported RRSIG behavior
  for 16–19 remain separate controls; algorithm 19 remains unknown.
- Rust 1.99.1 resolver check passed after adding the patch and dependency.

The daemon runs in [`PQ-DNSSEC-INTEGRATED-14-19.md`](PQ-DNSSEC-INTEGRATED-14-19.md)
predate this patch. Current source-bound valid/bogus algorithm-18 route and
UDP-to-TCP observations are recorded separately in
[`PQ-DNSSEC-INTEGRATED-18-CANDIDATE.md`](PQ-DNSSEC-INTEGRATED-18-CANDIDATE.md).

## Interoperability guidance

BIND 9.21.28 provides useful test patterns: it treats a 32-byte seed as its
ML-DSA-44 private key, checks the 1,312-byte public key, algorithm 18 and
2,420-byte signature in its system/wire tests, and documents generation,
signing and validation. PowerDNS separates ML-DSA key operations from Recursor
validation and gates support on `HAVE_LIBCRYPTO_ML_DSA_44` and
`NID_ML_DSA_44`. Their OpenSSL/C++ implementation is not directly reusable in
this Rust workspace. These are candidate interoperability references, not
independent vectors already run against this patch.

## Remaining Q044 work

1. Compare independent BIND and PowerDNS algorithm-18 DNSKEY/RRSIG vectors.
2. Expired DNSKEY/RRSIG and signed denial daemon cases are now covered by the
   [later candidate replay](PQ-DNSSEC-DNSKEY-AND-DENIAL-CANDIDATE.md). Add dual
   classical/PQ chains and independent denial interoperability. The earlier
   replay exercised large-answer UDP truncation and TCP retry for algorithm 18.
3. Exercise authenticated-DS and mixed classical/PQ chains before deciding
   whether to add an explicit anti-downgrade policy; preserve the current
   default until that policy has separate review.
4. Keep algorithm 19 separate and unsupported. Gate signing, rollover, key
   import and release claims on S10 and S15 evidence.
