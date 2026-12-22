# ML-DSA-44 rollover and signed denial over encrypted DNS

Q044 case `S05-PQ-DNSSEC-001`. At `5fe8c5f`, the [native TCP rollover
schedule](PQ-DNSSEC-BIND-KSK-CB3C5CC.md) ran twice over DoT and twice over HTTP/2
DoH. Each trial used one persistent Rust daemon with `require_pq_dnssec`
and `--tls-require-hybrid` enabled. A single BIND authority reloaded the signed
parent and child zones in place. Direct SOA, DS and DNSKEY controls checked
the current publication before each phase. BIND `dnssec-verify` validated
the synthetic zones independently of the Rust daemon.

| Published state | A lookup | Absent name | AAAA at the existing A owner |
|---|---|---|---|
| Old DS, prepublication, dual DS or cutover with both signatures | Authenticated A | Authenticated NXDOMAIN | Authenticated NODATA |
| Replacement DS, only retired key signs the DNSKEY RRset | SERVFAIL, EDE 6, AD clear | SERVFAIL, EDE 6, AD clear | SERVFAIL, EDE 6, AD clear |
| Replacement key and signature | Authenticated A after backoff | Authenticated NXDOMAIN after backoff | Authenticated NODATA after backoff |

One fresh resolver per trial authenticated all three responses during dual DS
publication. A second fresh resolver authenticated the repaired chain while
the persistent resolver held its cached failures. The persistent resolver
recovered after the four-second failure backoff. The authenticated negative
replies carried the same ML-DSA-44 SOA and NSEC signatures and NSEC intervals
as the authoritative controls.

The four trials produced 180 replies. All 72 warm reads and all 12 reads
during failure backoff made zero upstream requests. Cold A reads each made
four requests. The retired-signature denial reads made six or seven requests
each, including two DNSKEY queries and NS lookups for the query name and
zone. Q040 still needs to compare and explain this cold peer work.
[Source and typed observations](pq-dnssec-bind-ksk-encrypted-5fe8c5f.json)

BIND logged resolver queries on the dedicated encrypted listener. An
independent OpenSSL client verified the certificate chain and name, TLS 1.3,
X25519MLKEM768, and ALPN `dot` or `h2` at that listener. The capture kept all
four network namespaces allocated until the end of the last trial. Offline
verification rejected nine deliberate controls, including namespace reuse,
a substituted classical TLS group, a missing NSEC interval and AD on a
failed NODATA reply.

Use the [BIND 9.21.30-dev DoH build](PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#ipv6-encrypted-forwarding-and-pinned-bind-reproduction)
and the BIND signing tools from the same upstream revision. The replay
builds the fixture-enabled daemon with locked Rust 1.99.1. Linux user and
network namespaces are required.

```sh
python3 -B tools/reference/check_bind_ksk.py --bind-build "$BIND_SIGNING_BUILD" --encrypted-named "$BIND_DOH_NAMED"
python3 -B tools/reference/check_bind_ksk.py --verify evidence/s05/pq-dnssec-bind-ksk-encrypted-5fe8c5f.json
```

The capture covers one strict view and native IPv4 encrypted forwarding.
The [NSEC3 follow-up](PQ-DNSSEC-BIND-KSK-NSEC3-0EAD5A3.md) repeated the rollover
with NSEC3 denial. A separate [mixed-view replay](PQ-DNSSEC-BIND-KSK-VIEWS-921E83B.md)
checked both validation views during the NSEC3 rollover. Applicable pinned
Technitium comparisons and independent review remain open.
