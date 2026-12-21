# Live BIND parent-DS route for ML-DSA-44

Case `S05-PQ-DNSSEC-001` (Q044). Candidate source is
`b603670f8f5158dbc4e3a80f66ac9e1760d94902`. The
[runner](../../tools/reference/check_bind_parent_ds.py), [synthetic signed
zones](fixtures/q044-bind-live/manifest.json), and [typed observations](pq-dnssec-bind-live-parent-ds-observations.json)
record seven scenarios, each repeated in a fresh user and network namespace.
The zones contain public DNS records and signatures, with no private keys.
The report records SHA-256 digests of the candidate daemon, BIND `named`,
`Cargo.lock`, and each zone. Its BIND binary hash is
`0096868c5d22f3807c584c7d2fb8ff18982ddfc56f4a210e5f55c9254e6f0ef6`;
the signed zone header identifies `dnssec-signzone 9.21.30-dev` but does not
pin the BIND source revision or build options. That provenance remains a
reproduction gap.

The root's Ed25519 DNSKEY is the sole configured trust anchor. Separate BIND
authoritative peers serve the root, `test.`, and `example.test.` zones. The
Rust daemon follows root DNSKEY, signed parent DS, child DNSKEY, and leaf A
queries. The runner checks those peer queries and the DNS reply over UDP and
TCP, with CD clear and set. Large positive answers truncate over UDP and
complete over TCP.

| Scenario | Parent DS and leaf signatures | Checked result |
|---|---|---|
| `valid` | PQ DS; valid ML-DSA-44 A | AD, TCP A answer |
| `bad_ds` | Mismatched PQ DS | SERVFAIL, EDE 6, no AD |
| `bad_leaf` | PQ DS; corrupted ML-DSA-44 A | SERVFAIL, EDE 6, no AD |
| `mixed` | Ed25519 and PQ DS; both A signatures valid | AD, TCP A answer |
| `mixed_bad_pq` | Ed25519 and PQ DS; only PQ A signature corrupted | AD, TCP A answer |
| `pqonly_valid` | PQ DS only; both A signatures valid | AD, TCP A answer |
| `pqonly_bad_pq` | PQ DS only; valid Ed25519 A, corrupted PQ A | AD, TCP A answer |

The last result is a concrete boundary of the current validator: an
authenticated PQ-only DS establishes the DNSKEY RRset, but ordinary DNSSEC
accepts any valid signature over the A RRset. It does not require the A RRset
to carry a valid PQ signature. This is the current default disposition, not
evidence that an optional authenticated-DS require-PQ policy exists. CD set
bypasses bogus checks in the two negative scenarios; the report retains AD
and EDE details for each transport and run.

This verifies a live signed parent-DS daemon route, mixed signature handling,
and the observed downgrade boundary. It does not establish PowerDNS served-zone
interoperability, algorithm 19 support, a require-PQ policy, comparison against
the pinned C# reference, independent review, or S05 acceptance.

## IPv6 encrypted forwarding and pinned BIND reproduction

At `4b36462`, the native Rust resolver forwarded over IPv6 DoT and DoH/2
to BIND 9.21.30-dev built from `015acf8cbde8a87148ad0e9674db115841425904`
with DoH enabled, libnghttp2 1.64.0 and OpenSSL 3.5.10. BIND served the root,
parent and child signed zones on one authoritative listener. Rust authenticated
them from the fixture’s Ed25519 root anchor. A separate three-peer IPv4
iterative replay against the same BIND build reproduced all seven original
scenarios twice, including the peer queries and UDP/TCP replies.
[IPv6 capture](pq-dnssec-bind-ipv6-4b36462.json) ·
[Iterative repetition](pq-dnssec-bind-iterative-4b36462.json) ·
[BIND source](https://github.com/isc-projects/bind9/tree/015acf8cbde8a87148ad0e9674db115841425904)

| Signed child and parent DS | Ordinary DNSSEC | Require advertised PQ |
| --- | --- | --- |
| Valid ML-DSA-44 alone, or valid alongside Ed25519 with mixed or PQ-only DS | Authenticated A | Authenticated A |
| Mismatched DS or invalid sole ML-DSA-44 leaf signature | SERVFAIL, EDE 6 | SERVFAIL, EDE 6 |
| Valid Ed25519 alongside invalid ML-DSA-44, with mixed or PQ-only DS | Authenticated A | SERVFAIL, EDE 6 |

Each row’s underlying scenarios ran twice per transport and policy. Cold
queries reached BIND from the configured IPv6 source `2001:db8::22` on
one connection per resolver. Warm replies repeated the client outcome with
zero additional DNS queries. With TLS 1.3 and X25519MLKEM768 as the only
permitted group on both ends, both transports carried the full DNSSEC chain.
An independent certificate-verified OpenSSL connection measured the server’s
group, TLS version and ALPN (`dot` or `h2`).

A separate X25519-only listener served the valid chain under ordinary TLS
policy. Required-hybrid clients returned SERVFAIL and BIND logged zero DNS
queries. These controls distinguish handshake refusal from a DNSSEC validation
failure. In total the capture contains 64 Rust/BIND trials and 128 client
replies. Algorithm 19, rollover, ECS on this IPv6 route, and comparison with
the pinned C# server remain open.

Run the commands below from the repository root with the BIND checkout at the
revision above. The BIND build needs OpenSSL 3.5 with ML-DSA-44, libnghttp2
development files and the normal BIND build dependencies. Capture requires
Linux user/network namespaces, IPv6 loopback and OpenSSL 3.5 `s_client`.
The IPv6 capture builds the fixture-enabled Rust daemon with locked, offline
Rust 1.99.1 and emits JSON on stdout.

```sh
meson setup .reference/bind-ipv6-build "$BIND_SRC" --buildtype=release -Ddoh=enabled
ninja -C .reference/bind-ipv6-build named
python3 -B tools/reference/check_bind_ipv6_forwarding.py --named .reference/bind-ipv6-build/named
python3 -B tools/reference/check_bind_parent_ds.py --named .reference/bind-ipv6-build/named --daemon target/debug/tdnsd
python3 -B tools/reference/verify_evidence.py
```
