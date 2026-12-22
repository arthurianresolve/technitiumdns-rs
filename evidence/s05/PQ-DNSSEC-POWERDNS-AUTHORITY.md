# PowerDNS Authoritative algorithm-18 signing and resolver interoperability

For Q044 (`S05-PQ-DNSSEC-001`), PowerDNS Authoritative generated fresh
ML-DSA-44 keys and signed live DNS answers. The Rust daemon authenticated the
child through a synthetic Ed25519 root and parent. PowerDNS also served seven
presigned BIND fixture combinations from the same authoritative backend.
The measured package identifies the [audited PowerDNS commit](https://github.com/PowerDNS/pdns/tree/3c046737bd0f18543d325cc30071b9f393c033db)
as `5.2.0-alpha2.199.master.g3c046737b`. Its build reports
`libcrypto-mldsa44` and `pdnsutil list-algorithms with-backend` identifies
algorithm 18 as `MLDSA44 using OpenSSL MLDSA`.

## Observations

Nine scenarios ran twice in fresh user/network namespaces. An ordinary and
a strict advertised-PQ view shared one Rust process per trial. Each view read
the A over UDP and TCP, repeated the TCP lookup, looked up an absent name,
then requested the A with CD. The fixture-enabled daemon trusted only the root
public key and forwarded to PowerDNS over UDP with TCP fallback.
[Public keys, signatures and typed results](pq-dnssec-powerdns-authority-efa2883.json) · [Capture and verifier](../../tools/reference/check_powerdns_authority.py)

| Child and delegation | Checked A in ordinary view | Checked A in strict view | Checked absent name |
|---|---|---|---|
| PowerDNS online signing or BIND presigned, matching DS | AD | AD | NXDOMAIN with AD |
| Either signer, mismatched child DS | SERVFAIL, EDE 6 | SERVFAIL, EDE 6 | SERVFAIL, EDE 6 |
| Presigned, altered sole ML-DSA-44 leaf signature | SERVFAIL, EDE 6 | SERVFAIL, EDE 6 | NXDOMAIN with AD |
| Presigned, valid Ed25519 and ML-DSA-44 signatures, dual or PQ-only DS | AD | AD | NXDOMAIN with AD |
| Same mixed sets, altered ML-DSA-44 leaf signature | AD | SERVFAIL, EDE 6 | NXDOMAIN with AD |

All 18 authorities returned TC to the direct 1,232-byte UDP leaf query.
A native online-signed TCP A response was 2,525 bytes, including its
2,420-byte signature. The child DNSKEY public key was 1,312 bytes. Rust's
ordinary and strict cold requests each reached the authority over UDP and
retried over TCP. Authority counters and transport/source-tagged query logs
agreed. Across the 36 views, the two TCP leaf reads following the initial
UDP lookup made zero additional authority queries. CD returned the A with AD
clear and EDE 6 in cases where the checked leaf was bogus.

The verifier recomputes child DS digests from public DNSKEY data, checks
returned proof hashes against the direct authority observations and attributes
root, parent, child and cache work. The separate OpenSSL replay verifies the
canonical A RRset signatures, including valid classical siblings and altered
PQ signatures. The original counter check accepted JSON `false` as zero.
The offline verifier now requires integer counters and rejects missing,
boolean or floating-point query counts before attributing any warm reads.
Only public signature material is retained. The capture uses
the PowerDNS BIND backend, synthetic zones and OpenSSL 3.5.10.
PowerDNS Recursor validation, encrypted PowerDNS transports and authoritative
signing in Rust are separate questions.

## Reproduction

The Debian 13 amd64 packages came from the signed `trixie-auth-master` index.
Both have version `5.2.0~alpha2+master.199.g3c046737b-1pdns.debian13`.
The InRelease signature verified under the PowerDNS release key
`9FAAA5577E8FCF62093D036C1B0C6205FD380FBB`; the package checksums matched
the SHA-256-verified Packages index. [PowerDNS package repository](https://repo.powerdns.com/)

| File | SHA-256 |
|---|---|
| [pdns-server](https://repo.powerdns.com/debian/pool/main/p/pdns/pdns-server_5.2.0~alpha2+master.199.g3c046737b-1pdns.debian13_amd64.deb) | `c3bcac8af25285e3ea1593222bc934e4994f964ddcf173d1762c0213e8f4a264` |
| [pdns-backend-bind](https://repo.powerdns.com/debian/pool/main/p/pdns/pdns-backend-bind_5.2.0~alpha2+master.199.g3c046737b-1pdns.debian13_amd64.deb) | `fdc03b37ef76ea3897dad25fea7d30a24ca5035c2051e6d181eb08508d9b7e15` |

Extract both packages to the same prefix with `dpkg-deb -x`. Supply their
shared-library dependencies through the loader. On the measured host these
included Debian's `libboost-program-options1.83.0` and `libluajit-5.1-2`.
Run from the Rust repository with user/network namespaces enabled.

```sh
python3 -B tools/reference/check_powerdns_authority.py --prefix "$POWERDNS_PREFIX"
python3 -B tools/reference/check_powerdns_authority.py --verify-signatures \
  evidence/s05/pq-dnssec-powerdns-authority-efa2883.json
python3 -B tools/reference/verify_evidence.py
```

The first command starts only disposable loopback listeners and creates fresh
keys for online signing. The signature replay needs the public record and an
ML-DSA-capable OpenSSL CLI. The standard offline verifier needs neither
PowerDNS nor its crypto provider.

An initial gsqlite3 `zone load` followed by `set-presigned` produced an
apex-to-apex NSEC with the signature for an apex-to-NS interval. Rust returned
SERVFAIL. Loading the existing master files with the BIND backend reproduced
the signed NSEC interval and authenticated NXDOMAIN. The offline check requires
`example.test. → ns.example.test.` for this fixture.

## Historical algorithm-18 authority replay at `89f5ef8`

The pinned PowerDNS Authoritative 5.2.0-alpha2.199 build was replayed against the Rust runtime at `89f5ef8`. Nine signing and presigned-zone scenarios each ran twice in fresh isolated namespaces. Across 18 trials, both Rust policy views checked valid ML-DSA-44 data and denial, rejected altered signatures and mismatched DS, and exercised CD behavior, direct UDP truncation, TCP completion, and warm lookups. The report binds the package digests, OpenSSL/provider identity, fixtures, recorded runtime tree, and daemon executable.

[Historical report](pq-dnssec-powerdns-authority-89f5ef8.json) · [Capture and verifier](../../tools/reference/check_powerdns_authority.py)

This refreshes algorithm-18 served-zone interoperability. Pinned-Technitium compatibility, broader cross-zone transitions, independent review and integrated S05 acceptance remain open.

## Integrated replay at `f81a7e3`

The integrated runtime repeated the nine authority scenarios twice across online and presigned zones.
See the [verified report](pq-dnssec-powerdns-authority-f81a7e3.json)
and [Q044 review status](../../technitiumdns-rs/Technitium-Rust-PQ-DNSSEC.md#current-status).
