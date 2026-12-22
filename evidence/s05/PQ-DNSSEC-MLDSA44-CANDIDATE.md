# ML-DSA-44 DNSSEC verifier candidate

Case: `S05-PQ-DNSSEC-001`. Hickory crypto, adapter and isolated daemon-route
tests pass. Independent interoperability and other Q044 gates remain open.
This record documents candidate capability only and does not accept S05 or Q044.

## Implementation

The workspace patches Hickory `hickory-proto` 0.26.4 at upstream commit
`12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa`. Algorithm 18 is parsed as
`MLDSA44`, included in the supported-algorithm bitmap, decoded from its fixed
1,312-byte DNSKEY public key and verified against its fixed 2,420-byte FIPS 204
signature using RustCrypto `ml-dsa` 0.1.3. Algorithm 19 now has a separate
draft-07 MTL-ML-DSA-44 verifier candidate in
[`PQ-DNSSEC-MTL-CANDIDATE.md`](PQ-DNSSEC-MTL-CANDIDATE.md); it is not the FIPS
204 algorithm-18 verifier. These candidates do not accept S05, and parsing an
algorithm number or accepting an insecure delegation does not prove PQ
verification. DNSSEC key generation, signing and production capability
reporting are not implemented.

## Evidence available

- Hickory unit suite with the DNSSEC AWS-LC feature: 336 passed in the locked
  Rust 1.99.1 workspace run at `b17deec`. The added test
  signs and verifies a deterministic ML-DSA-44 message, rejects a changed
  message and corrupted signature, and rejects malformed key and signature
  lengths.
- Resolver adapter tests: algorithm 18 validates a signed chain and rejects a
  corrupted signature. Existing algorithm 14 and 15 valid/bogus tests still
  pass. Unsupported-only and mixed DS behavior and unsupported RRSIG behavior
  for 16–19 remain separate controls. Algorithm 19 has its separate draft-07
  full and condensed verifier and resolver integration tests in the MTL
  candidate record.
- Rust 1.99.1 resolver check passed after adding the patch and dependency.

## Algorithm-18 KSK transition regression

The standalone resolver probe signs six synthetic publication states with two
distinct deterministic ML-DSA-44 KSKs and a fixed Ed25519 ZSK. One resolver
instance handles the initial DS, prepublication, dual-DS overlap, DS cutover,
rejection when only the retired KSK signs DNSKEY after cutover, and recovery
after removing the old KSK. Synthetic DS, DNSKEY and A RRsets use one-second
TTLs; the test waits past those TTLs and past the ten-second bogus-validation
cache before repair. Every phase observes fresh A, DS and DNSKEY peer queries
and checks the expected answer or DNSSEC-bogus result. The targeted test and
all five tests in the PQ probe module pass on Rust 1.99.1.

The [integrated BIND replay](PQ-DNSSEC-BIND-KSK-CB3C5CC.md) then ran the
six states twice through a persistent native TCP resolver with advertised-PQ
validation. It confirmed warm reuse, retirement rejection and recovery after
the failure cache expired. Independent review, the broader route matrix and
authoritative rollover remain open.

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
4. Keep algorithm 19 separate from FIPS 204 ML-DSA-44 and tied to the current
   MTL draft and vectors. Gate signing, key import, authoritative rollover and
   release claims on S10 and S15 evidence.
