# Signature algorithm transition review

17 December 2026. This review answers whether the Rust port should replace
Ed25519 with another NIST-approved signature algorithm in response to the
supplied [deprecation schedule](https://referencesource.org/nist-cryptographic-algorithm-deprecation-schedule/).
It makes no production signing change or S05/S06 acceptance claim.

## Decision and sources

- Keep Ed25519 for DNSCrypt v2 certificate signatures. The
  [DNSCrypt protocol](https://github.com/DNSCrypt/dnscrypt-protocol/blob/master/draft-denis-dprive-dnscrypt.md#certificate-format)
  fixes a 64-byte Ed25519 signature and requires clients to verify it with the
  configured provider key. Substituting P-384 would change the protocol. Its
  proposed [post-quantum key-exchange profile](https://github.com/DNSCrypt/dnscrypt-protocol/blob/master/draft-denis-dprive-dnscrypt.md#post-quantum-key-exchange-pqdnscrypt)
  still uses Ed25519 certificate signatures; that profile does not by itself
  provide post-quantum certificate authentication.
- Keep Ed25519 DNSSEC validation coverage and add P-384 as a separate
  interoperability control. [RFC 9904](https://www.rfc-editor.org/rfc/rfc9904.html)
  moved the current DNSSEC algorithm recommendations to the
  [IANA registry](https://www.iana.org/assignments/dns-sec-alg-numbers).
  Algorithm 15 (Ed25519) is recommended for DNSSEC signing and validation;
  algorithm 14 (ECDSA P-384 with SHA-384) is permitted for signing and
  recommended for validation. S10 has not selected a production signing
  default.
- [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) includes EdDSA.
  [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) schedules both
  EdDSA, ECDSA and RSA signatures for deprecation after 2030 and disallowance
  after 2035 under NIST standards and guidance. P-384, Ed448 and RSA are
  therefore not post-quantum replacements for Ed25519. The dates do not
  themselves alter the DNSSEC or DNSCrypt wire protocols.

## Approved post-quantum candidates

[NIST IR 8547, Table 3](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
identifies ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) as post-quantum
signature families. ML-KEM (FIPS 203) is for key establishment, not a
certificate or DNSSEC signature. An algorithm's NIST approval does not imply
that this Rust implementation runs in a FIPS-validated module.

The [IANA DNSSEC algorithm registry](https://www.iana.org/assignments/dns-sec-alg-numbers)
assigns algorithm 18 to ML-DSA-44, with MAY statuses and an Internet-Draft
reference as of 17 December 2026. This supplies a candidate for S10/S15
interoperability work, not a reason to remove Ed25519 validation or select an
authoritative signing default now. Before production use, measure DNSKEY,
RRSIG and denial-response sizes, UDP truncation and TCP retry, validator and
parent-zone support, key rollover, and mixed-algorithm chains against
independent peers. SLH-DSA has no assigned DNSSEC algorithm in that registry.

DNSCrypt v2 fixes the provider key and certificate signature to Ed25519.
Its proposed post-quantum key-exchange profile still signs certificates with
Ed25519, so it does not supply post-quantum provider authentication. A
replacement needs an interoperable protocol profile and independently tested
provider-key distribution; changing the certificate bytes locally would
break existing clients. Revisit that protocol separately from DNSSEC in
S10/S15, while retaining the current opt-in classical transport.

## Candidate-only evidence

The [independent Python signer](../../tools/reference/independent_dnssec.py)
now generates either algorithm without changing its Ed25519 default. The
[signed-child daemon trial](../../tools/reference/independent_child.py)
checks algorithm numbers 15 and 14, public-key lengths 32 and 96 bytes, and
signature lengths 64 and 96 bytes. For each algorithm it verifies a signed
chain, a wrong-DS control and a corrupted-signature control with dnspython
2.9.2 and cryptography 51.0.1. The default Rust 1.99.1 daemon then exercises
the native child route with a matching parent DS, cold and warm authenticated
A replies, a mismatching DS, disabled validation and an altered signature.

Two fresh user/network namespaces passed all four daemon cases for each
algorithm. Their ten `S06-REFERRAL-001` summary lines agreed exactly. The
existing Ed25519 offline trial and its three negative controls passed, and
the repository evidence checker passed 206 tests. Raw process logs remain
ignored under `.reference/s05-p384-child-run-{a,b}.log`.

This adds a standards-oriented candidate control. No pinned original-server
P-384 observation was captured, so this cannot establish Technitium parity.
It also does not test signed-negative P-384 proofs, multi-key rollover,
arbitrary algorithms, or a FIPS-validated module. Q040 and integrated S05/S06
review remain open.
