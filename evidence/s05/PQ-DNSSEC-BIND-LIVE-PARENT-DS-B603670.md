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
