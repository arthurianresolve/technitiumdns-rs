# BIND ML-DSA-44 through the Rust resolver

Case `S05-PQ-DNSSEC-001` (Q044). Candidate base
`e393496ced0d5cd749cdb33ae02f4ad12c05b756` plus the
Hickory DNSKEY change and regression linked below. Rust 1.99.1, Linux,
`Cargo.lock` SHA-256 `cd3277e90a543a50283061e3cda867e3532da5d5315282f66e2fe3deae85e736`.
This is synthetic, local interoperability evidence; Q044 and S05 remain open.

## First discrepancy and correction

The pinned BIND 9.21.28 build (`015acf8`, OpenSSL 3.5.10) served the
synthetic `example.test.` zone signed with separate algorithm-18 KSK and ZSK.
The Rust route bound `example.test.` to BIND and configured its KSK as a
named trust anchor. Before correction, a checked A query returned SERVFAIL,
AD clear and EDE 6, although the separately recorded DNSKEY and A wire
signatures verified. The validator asked for a parent DS for the unanchored
ZSK before trying the anchored KSK's DNSKEY RRset signature. That DS lookup
cannot be answered at the child cut.

The correction tries the anchored KSK directly and skips the parent DS lookup
when at least one DNSKEY matches the configured named anchor. An anchored
DNSKEY must still produce a valid RRset signature to authenticate its other
keys. If none matches, the signed parent-DS path is retained. A present
anchor with no valid RRset signature remains bogus; this conservative
choice does not fall back to an unsigned delegation.

The focused `anchored_ksk_authenticates_unanchored_dnskey_without_ds` test
failed with the pre-fix condition (exit 101, no secure DNSKEY proof) and
passed after correction. The invalid ZSK signature remained bogus, and an
unanchored child validated through its signed parent DS. The vendored
Hickory suite passed 82/82 tests with `dnssec-aws-lc-rs`; the nine
DNSSEC-handle tests passed with `dnssec-ring`. The test-only standalone
`test-support` helper restores the upstream unit-test entry point without
adding a daemon runtime dependency.

With BIND at `127.0.0.1:15353` and freshly built `tdnsd` at
`127.0.0.1:15354`, a DO-enabled query for `www.example.test. A` observed:

| Transport | RCODE | AD | TC | Answers | Reply bytes |
|---|---:|---|---|---:|---:|
| UDP, 1232-byte EDNS payload | 0 | set | set | 0 | 45 |
| TCP retry | 0 | set | clear | 2 | 2525 |

The daemon SHA-256 was
`f74fda2200547d1e2571dc5fbd57948fad630d056c56622f59b700dce65a183e`;
the BIND binary SHA-256 was
`0096868c5d22f3807c584c7d2fb8ff18982ddfc56f4a210e5f55c9254e6f0ef6`.
The controlled zone, keys, configs and raw process state remain ignored under
`.reference/`; no private signing key or raw capture is committed.

## Scope and review

Implementation: `vendor/hickory-net/src/dnssec/mod.rs`. Regression:
`vendor/hickory-net/src/dnssec/handle_tests.rs`. This confirms one
KSK-anchored BIND-to-Rust resolver route and the large-answer UDP/TCP path.
It does not establish a parent-DS-authenticated BIND route, mixed-algorithm
BIND rollover, signed denial, algorithm 19, original C# behavior or a
PowerDNS-served zone. Authenticated-DS downgrade policy and independent
review remain separate Q044 gates.
