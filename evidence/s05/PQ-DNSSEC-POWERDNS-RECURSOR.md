# Algorithm 18 validation through PowerDNS Recursor and the Rust forwarder

For Q044 (`S05-PQ-DNSSEC-001`), PowerDNS Recursor authenticated a CNAME whose target was absent. The native Rust UDP forwarder returned SERVFAIL and EDE 6 on both cold and warm reads in ordinary and advertised-PQ views. Two fresh online-signed NSEC trials reproduced the difference at `bbbc4b1`. The CNAME owner exists. NXDOMAIN describes the terminal name. [Baseline observations](pq-dnssec-powerdns-recursor-bbbc4b1.json) · [RFC 2308 §2.1](https://www.rfc-editor.org/rfc/rfc2308#section-2.1)

The correction at `b1b459e` authenticates each explicit CNAME and checks the signed denial against the terminal question. The path requires a secure SOA and a complete, unambiguous chain of at most eight aliases. Wildcard answers retain their existing proof path. The unit regression covers reversed record order, duplicate or disconnected owners, loops, an unverified hop and an insecure SOA. [Implementation and regression](../../vendor/hickory-net/src/dnssec/mod.rs)

## Observed results

At `244aff0`, ten scenarios ran twice in fresh user and network namespaces. Each trial used one PowerDNS authority, one Recursor with packet caching disabled and one Rust daemon with two policy views. All three validators used the same synthetic root anchor and the same authority. The harness checked 444 client replies and compared authority UDP/TCP counters with source-tagged query logs. Seven scenarios used BIND-presigned children and three used PowerDNS online signing. [Corrected observations](pq-dnssec-powerdns-recursor-244aff0.json)

| Case | PowerDNS Recursor and ordinary Rust | Rust with advertised PQ required |
|---|---|---|
| Signed CNAME to absent target, NSEC and NSEC3 | NXDOMAIN with AD and signed CNAME | Same |
| Signed CNAME to existing AAAA-only target, queried for A, NSEC3 | NOERROR with AD, signed CNAME and denial of A | Same |
| Mismatched child DS or altered sole ML-DSA-44 leaf signature | SERVFAIL | Same |
| Valid Ed25519 sibling with altered ML-DSA-44 leaf signature, dual or PQ-only DS | A with AD | SERVFAIL with EDE 6 |

Cold leaf queries reached the authority over UDP and retried over TCP. On this schedule the Recursor fetched the absent NSEC3 target over UDP and TCP again on the repeated direct and alias lookups. Rust served both repeats without authority traffic. For a cold mismatched DS, the Recursor returned EDE 9 and Rust returned EDE 6. The Recursor also returned EDE 29 on repeated NSEC negative answers. These are observations of specific builds, cache settings and query order.

On the same Rust runtime tree, the algorithms 14–19 and advertised-PQ suites each passed twice at `6b4d61c`. The live Recursor comparison covers algorithm 18 over UDP with TCP fallback. Cross-zone mixed-policy aliases, algorithm-18 DNSKEY/DS rollover, equivalent encrypted routes and independent compatibility review remain open. [42 algorithm workloads](pq-dnssec-algorithms-6b4d61c.json) · [55 policy scenarios](pq-dnssec-policy-6b4d61c.json)

Later adapter and DNSSEC changes make the `244aff0` comparison historical for the current candidate. Its verifier still checks its recorded source and outcomes without claiming current-source coverage. The integrated rerun is linked below.

The [cross-zone follow-up at `0ead5a3`](PQ-DNSSEC-CROSS-ZONE-0EAD5A3.md) matched PowerDNS and Rust replies for aliases among classical, PQ, and unsigned zones. It records cold peer work and separate warm reads from both Rust views.

## Reproduction

Use the [PowerDNS Authority packages and prerequisites](PQ-DNSSEC-POWERDNS-AUTHORITY.md#reproduction) and the [Debian 13 amd64 Recursor package](https://repo.powerdns.com/debian/pool/main/p/pdns-recursor/pdns-recursor_5.6.0~alpha0+master.215.g3c046737b-1pdns.debian13_amd64.deb). Both builds identify [PowerDNS source `3c04673`](https://github.com/PowerDNS/pdns/tree/3c046737bd0f18543d325cc30071b9f393c033db). The signed package index identifies the Recursor package SHA-256 as `f66ffbbc30bb06d7bcdc07d0706874d211fc6a44e1a43ce5711d15b7ae50e207`. The runner checks the extracted executable digest and the reported `libcrypto-mldsa44` capability.

From a clean checkout, point the variables at the extracted authority prefix and Recursor executable, with their libraries on the loader path. Use `--before` at `bbbc4b1` for the failing schedule. The offline check reads the committed records without starting a DNS service.

```sh
python3 -B tools/reference/check_powerdns_recursor.py \
  --authority-prefix "$POWERDNS_AUTH_PREFIX" --recursor "$POWERDNS_RECURSOR"
python3 -B tools/reference/verify_evidence.py
```

## Historical Recursor comparison at `f8a8459`

The pinned PowerDNS Recursor and Authoritative builds were replayed against the Rust runtime at `f8a8459` in ten scenarios, each repeated in independent isolated processes. The schedule covered algorithm-18 valid and altered signatures, dual and PQ-only DS, signed CNAME denial, NSEC/NSEC3, UDP-to-TCP fallback, ordinary and strict advertised-PQ views, CD, and warm cache behavior. The comparator verified 444 replies across both repetitions, including 148 each from the Recursor, ordinary Rust view and strict Rust view. It also checked the recorded EDE differences and peer work. The evidence binds package and executable digests, fixture inputs, resolver runtime tree, process identities and authority counters.

[Historical report](pq-dnssec-powerdns-recursor-f8a8459.json) · [Capture and verifier](../../tools/reference/check_powerdns_recursor.py)

Cross-zone mixed-policy transitions, equivalent encrypted routes, pinned-Technitium compatibility and independent review remain open.

## Integrated replay at `f81a7e3`

The integrated runtime repeated ten scenarios twice. The comparator verified 444 replies across the Recursor and both Rust policy views.
See the [verified report](pq-dnssec-powerdns-recursor-f81a7e3.json)
and [Q044 review status](../../technitiumdns-rs/Technitium-Rust-PQ-DNSSEC.md#current-status).
