# BIND 9 ML-DSA-44 signed-zone wire check

Case `S05-PQ-DNSSEC-001` (Q044). Candidate base `d3146515870019cd7feef5912584a609c4e68213` plus the test and public wire fixtures linked below. This is external authoritative-wire and Rust verifier evidence, not integrated resolver-route acceptance.

The isolated BIND source was pinned to [`015acf8c`](https://github.com/isc-projects/bind9/tree/015acf8cbde8a87148ad0e9674db115841425904), built as `9.21.30-dev` with OpenSSL 3.5.10, and detected `EVP_PKEY_ML_DSA_44`. Build inputs and private keys stayed under ignored `.reference/`. The synthetic `example.test.` zone held SOA, NS, `ns` A and `www` A records. BIND generated one MLDSA44 KSK (tag 44831) and one ZSK (tag 10456), with publication and activation at 2019-01-01. `dnssec-signzone` signed from 2020-01-01 to 2035-01-01, and `dnssec-verify -o example.test. zone-fixed.db.signed` reported a fully signed MLDSA44 zone. The long test-only window avoids a wall-clock expiry in the wire fixture; this check does not evaluate resolver signature-time policy.

`named` served the signed zone on `127.0.0.1:15353` with recursion off. DO-enabled UDP requests at payload 1232 for `example.test. DNSKEY` and `www.example.test. A` each returned TC set and zero answers. TCP requests returned four DNSKEY-answer records (two keys and two signatures) in 7,625 bytes and A plus RRSIG in 7,486 bytes. A second fresh `named` process returned byte-identical TCP replies for the fixed requests. Only these public synthetic replies were committed:

| Fixture | SHA-256 |
|---|---|
| [DNSKEY TCP wire](../../vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire) | `31d937c25be02a3fd716817b3c16733669f58dcd75c1b7ffe44f2d9ee86aea74` |
| [A TCP wire](../../vendor/hickory-proto/src/dnssec/testdata/mldsa44_bind_a.wire) | `c13499a11d8932ec1c6800b118504d2a04e2cefb5b9f6e385be52c3912226e17` |

The [Rust test](../../vendor/hickory-proto/src/dnssec/crypto.rs) decodes both DNS replies, verifies both DNSKEY RRSIGs and the A RRSIG against the emitted ML-DSA-44 keys, and rejects a corrupted A signature. Its KSK SHA-256 DS for `example.test.` matches BIND `dnssec-dsfromkey`: tag 44831, algorithm 18, digest type 2, `02066215ec42d0b041bb6b3f1a5c6d672b0cbdd85ae3fa40d594e2c9f8032fff`. All three focused ML-DSA tests passed with both crypto backends:

```sh
cargo test -p hickory-proto --locked --offline --features dnssec-ring test_mldsa44
cargo test -p hickory-proto --locked --offline --features dnssec-aws-lc-rs test_mldsa44
```

This verifies independently signed DNSKEY and A RRsets at the Rust wire/crypto boundary, including packet size and BIND UDP truncation observations. It does not show Rust's automatic TCP retry against BIND, DS-chain authentication by a resolver, negative answers, mixed-algorithm rollover, or a PowerDNS served zone. Q044 and integrated S05 acceptance remain open.
