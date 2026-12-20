# Algorithm-18 external vector check

Case `S05-PQ-DNSSEC-001` (Q044). Tested on base `c6e631a52f991dfecab7dbaefd4dffe3ccf23c7b` plus the fixture and test linked below, with Rust 1.99.1. The input is a public synthetic test vector, not a reference capture or a private signing key.

The [pinned PowerDNS signer test](https://github.com/PowerDNS/pdns/blob/3c046737bd0f18543d325cc30071b9f393c033db/pdns/test-signers.cc) (blob `841c599f885438a9a6ac177c9f27874d50361d5b`) contains the draft-02 ML-DSA-44 DNSKEY, canonical signed message and signature. The [pinned BIND DNSKEY](https://github.com/isc-projects/bind9/blob/015acf8cbde8a87148ad0e9674db115841425904/tests/dns/testdata/dst/Kexample.com.%2B018%2B59829.key) (blob `7ae4b038bf42191169d911aac1749cff1fdca687`) uses the same public key; its [system test](https://github.com/isc-projects/bind9/blob/015acf8cbde8a87148ad0e9674db115841425904/bin/tests/system/mldsa/tests_mldsa.py) expects key tag 59829 and the SHA-256 DS for `example.com.`. The checked-in [fixture](../../vendor/hickory-proto/src/dnssec/testdata/mldsa44_powerdns_draft02.txt) retains only the public key, signed message and signature from PowerDNS (SHA-256 `ab80cf429e2cc5af9d6c2eef67f9bd470d923385dd1c3eac7bb8455e06d8ec22`). It contains no private seed or key.

The [Rust verifier test](../../vendor/hickory-proto/src/dnssec/crypto.rs) checks the 1,312-byte DNSKEY and 2,420-byte signature, verifies the PowerDNS signature over its recorded message, rejects altered message and signature bytes, and matches the BIND key tag and DS digest. Run:

```sh
cargo test -p hickory-proto --locked --offline --features dnssec-ring test_mldsa44_powerdns_draft02_vector
cargo test -p hickory-proto --locked --offline --features dnssec-aws-lc-rs test_mldsa44
```

Result: the focused ring test and both AWS-LC ML-DSA tests passed. The vendored crate's standalone test executable previously failed to link because its `once_cell/critical-section` feature had no test implementation; a development-only `critical-section/std` dependency supplies that implementation. The production dependency features are unchanged. The stock evidence verifier, workspace formatting check and API plan check also passed.

This establishes raw algorithm-18 signature verification and DNSKEY/DS serialization against external published vectors. It does not exercise a BIND or PowerDNS authoritative server, resolver route, denial proof, rollover, authenticated-DS downgrade policy or the algorithm-19 MTL format. Q044 and S05 acceptance remain open.
