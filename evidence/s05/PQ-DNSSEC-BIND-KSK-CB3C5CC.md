# ML-DSA-44 KSK rollover through a native TCP forwarder

Case `S05-PQ-DNSSEC-001` (Q044). At `cb3c5cc`, one Rust daemon per run
forwarded to BIND and validated against a synthetic Ed25519 root anchor
with `require_pq_dnssec` enabled. BIND `dnssec-signzone` and
`dnssec-verify` generated and checked each signed parent and child
publication independently of the Rust daemon. Each run used a separate
loopback namespace. The ML-DSA-44 ZSK remained fixed.
[Replay and source record](pq-dnssec-bind-ksk-cb3c5cc.json)

| Published state | Persistent resolver | Fresh resolver control |
|---|---|---|
| Old DS and old KSK | Authenticated A | |
| Old DS with both DNSKEY signatures | Authenticated A | |
| Both DS records and both DNSKEY signatures | Authenticated A | Authenticated A |
| New DS with both DNSKEY signatures | Authenticated A | |
| New DS with only the old KSK signing DNSKEY | SERVFAIL, EDE 6, AD clear | |
| New DS, new KSK and its signature | Cached SERVFAIL before backoff expired, then authenticated A | Authenticated A during the persistent resolver's backoff |

Across two runs, the persistent resolver made four BIND requests on each
cold read and zero on each warm read. The cold requests included the leaf A,
child DNSKEY and parent DS. The two fresh controls per run each made four
requests. The resolver authenticated the same A record from the fixed ZSK
before and after the rollover. BIND reloaded in place, and direct SOA, DS,
DNSKEY and A reads confirmed each publication before the resolver checks.

The replay waited past the two-second record TTLs between steady states and
past the four-second failure backoff before the persistent resolver's repair
read. The fresh resolver authenticated the repaired chain while the persistent
resolver still had a cached failure. Five offline controls rejected a wrong
DS set, AD on the retired-signature failure, warm peer work, early recovery
and daemon PID reuse.

The [BIND build](https://github.com/isc-projects/bind9/tree/015acf8cbde8a87148ad0e9674db115841425904)
reported 9.21.30-dev with OpenSSL 3.5.10. The typed report binds the four BIND
executables and the fixture-enabled Rust daemon to their digests. Private
synthetic keys are created in a temporary directory and removed at the end
of each capture. Run on Linux with user and network namespaces available.

```sh
python3 -B tools/reference/check_bind_ksk.py --bind-build "$BIND_BUILD"
python3 -B tools/reference/check_bind_ksk.py --verify evidence/s05/pq-dnssec-bind-ksk-cb3c5cc.json
```

The [encrypted follow-up](PQ-DNSSEC-BIND-KSK-ENCRYPTED-5FE8C5F.md) added DoT,
HTTP/2 DoH and signed NSEC denial. Q044 still requires broader
interoperability, any applicable pinned Technitium comparison, and independent
review. Authoritative signing and key lifecycle management remain S10 work.
