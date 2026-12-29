# Hickory protocol patch set

Base: Hickory DNS `hickory-proto` 0.26.4, upstream commit
[`12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa`](https://github.com/hickory-dns/hickory-dns/tree/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa)
(`v0.26.4`). The workspace patches crates.io to this source directory so the
resolver and every other Hickory consumer use the same implementation.

The local changes add DNSSEC algorithm 18 (ML-DSA-44) parsing, supported
algorithm advertisement, DNSKEY decoding and RRSIG verification with the
RustCrypto `ml-dsa` 0.1.3 implementation of final FIPS 204. Tests cover a valid
signature, changed signed data, corrupted signature bytes, and malformed key
and signature lengths.

The [external vector test](../../evidence/s05/PQ-DNSSEC-EXTERNAL-VECTOR-C6E631A.md)
verifies a PowerDNS draft signature and BIND DNSKEY/DS values. The
[BIND signed-zone wire test](../../evidence/s05/PQ-DNSSEC-BIND-WIRE-D314651.md)
verifies BIND-generated DNSKEY and A RRsets against captured public DNS
replies. A development-only `critical-section/std` dependency lets the
vendored crate's standalone tests link; the production dependency features
are unchanged. Full resolver-route interoperability remains open.

Algorithm 19 (MTL-ML-DSA-44) now has a draft-07 verifier with cSHAKE128,
independent VeriSign full/condensed vectors and public DNS wire fixtures made
with OpenSSL/PyCryptodome. `MtlLadderCache` is explicitly owned by a validating
resolver; raw public-key verification is stateless. The cache binds exact key
bytes and SID, bounds entries and accounted bytes, and never grants DNSKEY
trust or extends signature lifetime. The network patch supplies response
ladders and restores complete verified signatures before caching. The native
resolver uses the same parser to split an authenticated full signature when a
previous RRSIG in the outgoing message already carries its exact signed ladder.
See the [candidate evidence](../../evidence/s05/PQ-DNSSEC-MTL-CANDIDATE.md).

DNSSEC signing, key-file loading, authenticated-DS require-PQ policy and
large-response transport policy remain separate gates. The extracted VeriSign
public test data retains its Clear BSD licence in `src/dnssec/testdata/`; no
VeriSign runtime code is linked.

Hickory retains its upstream MIT/Apache-2.0 licensing. The `ml-dsa` crate is
Apache-2.0 OR MIT. See the upstream licenses and the workspace dependency lock
for exact package versions and checksums.

## S05-DNAME-REDIRECTION

Represent DNAME as typed name RDATA for RFC 6672 validation. Its target is
emitted without name compression and lowercased only for DNSSEC canonical
encoding; the ordinary wire spelling is preserved. Binary and text parsing,
record-type identity, display and serialization use the same representation.
The wire/canonical regression is in `src/rr/rdata/name.rs`; signed alias
validation is exercised by `crates/tdns-resolver/tests/dname_resolution.rs`.

## Cache ownership reporting

The [Q046 observer](../../evidence/material-improvements/Q046-NATIVE-SOCKETS.md)
samples retained authenticated MTL ladders and the same byte charges used
for admission. Lock contention leaves both occupancy fields unavailable.
