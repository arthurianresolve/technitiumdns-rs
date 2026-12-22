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
replies. The following replay adds ECS on this IPv6 route. Algorithm 19, rollover and
a comparison with the pinned C# server remain open for this BIND fixture.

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

## Algorithm 18 with ECS and two policy views

The pinned BIND server served the same signed zones over IPv6 DoT and DoH/2. With ECS enabled, Rust sent a capped /24 or /56 on the leaf A query. BIND logged no ECS on any DS or DNSKEY query. A second client host inside the same capped subnet received its own /32 or /128 in the warm reply, with scope zero. The pinned BIND source initializes ECS scope to zero and includes that scope in the response option. [BIND ECS encoding](https://github.com/isc-projects/bind9/blob/015acf8cbde8a87148ad0e9674db115841425904/lib/ns/client.c#L1098-L1141)

| Client ECS | Isolated ordinary and strict views at `09e2f5f` | Both views on one daemon at `415bd15` |
| --- | --- | --- |
| None | [64 control trials](pq-dnssec-bind-family-0-09e2f5f.json) | — |
| IPv4 | [64 trials](pq-dnssec-bind-family-4-09e2f5f.json) | [24 trials](pq-dnssec-bind-views-4-415bd15.json) |
| IPv6 | [64 trials](pq-dnssec-bind-family-6-09e2f5f.json) | [24 trials](pq-dnssec-bind-views-6-415bd15.json) |

Across 384 single-view replies, the DNSSEC outcomes and ordered peer queries matched the no-ECS control. X25519MLKEM768-only peers served the seven DNSSEC scenarios. When the peer offered only X25519 and the daemon required hybrid TLS, the daemon returned SERVFAIL and BIND logged zero DNS queries. The optional-hybrid control reached the same X25519-only peer and validated the signed answer.

The shared-daemon runs used separate IPv6 client source addresses to select ordinary and strict policy. Both views received identical client ECS options. Trials exercised a valid ML-DSA-44 leaf and a mixed-signature leaf with a corrupted PQ signature under mixed or PQ-only parent DS. For both mixed-leaf cases the ordinary view returned AD and the strict view returned SERVFAIL with EDE 6. Reversing which view populated its cache first preserved both results. All 192 reads matched the corresponding isolated-view reply and ordered peer work. Each view fetched its own cold chain. Every warm read added zero queries. These are client and peer observations. The separate Ed25519 replay measures internal cache entries.

To reproduce the ECS rows, run the IPv6 forwarding runner above with `--ecs-family 4` or `--ecs-family 6`. Add `--paired-views` for the shared-daemon schedule. The offline verifier checks the two repetitions, peer binary, signed zones, source revisions, client echo, validation queries, and agreement between isolated and shared views. The [MTL-NSD DoT replay](PQ-DNSSEC-MTL-CANDIDATE.md#native-dot-with-a-signed-parent-and-ecs) covers algorithm 19 with ECS. The pinned-original PQ-policy comparison remains open.

### Cache entries selected by the two views

For Q043 (`S05-ECS-001`), the stock runtime at `9409208` reproduced the
192 replies and ordered upstream query sequences from `415bd15`. An
instrumented daemon built from the same runtime tree at `7ea55cb` repeated
the schedule and matched the live replies and peer work. The observer matched
the answer returned by the pool to the stored object in the ECS scope index.
The peer binary matched the earlier pinned BIND build. [Stock, observer and provenance records](resolver-bind-ecs-cache-7ea55cb.json)

| Observation | Result |
|---|---|
| Views | Each cold read created a separate route entry. Reversing which view queried first preserved the two route identities. |
| ECS selection | All 192 reads selected a covering entry on their own route. The reported scope was zero in both address families. |
| Valid data | 128 reads selected the authenticated answer with a 60-second lifetime and stale eligibility. |
| Mixed signatures in the strict view | 64 reads selected the five-second DNSSEC diagnostic with stale service disabled. |
| Warm reuse | 96 warm reads used the stored object and caused zero additional peer queries. No retry, failure-map entry or flight remained at the observed reads. |

All client connections to the Rust daemon used IPv6. Client ECS covered
IPv4 and IPv6, and the upstream connections used IPv6 DoT or DoH/2. The
BIND fixture reports scope zero. Overlapping positive scopes, exact-source
fallback and expiry still need a separate signed replay across both views.
The pinned Technitium comparison and independent review remain open.

```sh
python3 -B tools/reference/check_bind_ipv6_forwarding.py \
  --named "$BIND_NAMED" --paired-views --ecs-family 4 > "$STOCK_IPV4"
python3 -B tools/reference/check_bind_ipv6_forwarding.py \
  --named "$BIND_NAMED" --paired-views --ecs-family 6 > "$STOCK_IPV6"
python3 -B tools/reference/observe_bind_ecs_views.py \
  --named "$BIND_NAMED" --stock "$STOCK_IPV4" "$STOCK_IPV6"
python3 -B tools/reference/verify_evidence.py
```

The observer builds in a detached worktree and applies its probe to that
copy. Offline controls reject a route substitution, altered lifetime or
stale status, a missing read, a false cache-hit flag and reuse of the stock
executable identity. [Controls](../../tools/reference/test_bind_ecs_cache_observer.py)


## Historical encrypted replay at `c579eb8`

The source-bound [IPv6 DoT/DoH replay](pq-dnssec-bind-ipv6-c579eb8.json)
passed 64 signed algorithm-18 trials against the pinned BIND binary, including
valid and bogus chains, ordinary and strict validation, and hybrid and
classical TLS controls. The [iterative replay](pq-dnssec-bind-iterative-c579eb8.json)
repeated seven scenarios twice; its [parent-DS record](pq-dnssec-bind-live-parent-ds-c579eb8.json)
retains the paired live observations. All records bind the daemon and BIND
digests, source revision, lockfile, fixtures and trial results. Later resolver and
transport changes superseded this runtime. Q044's original
Technitium comparison, independent policy review, mixed-zone rollover and
integrated S05 acceptance remain open.

## Historical algorithm and policy replays at `24f863d`

Two isolated daemon runs on Rust 1.99.1 produced identical typed summaries
for all 42 algorithm-14–19 workloads and all 55 advertised-PQ policy
scenarios. The [algorithm](pq-dnssec-algorithms-24f863d.json) and
[policy](pq-dnssec-policy-24f863d.json) records bind the run processes,
executables, lockfile, runtime snapshot and source revision. The offline
verifier checks these historical records against the archived expected
outcomes; Q044 still requires independent review and the remaining integration
and interoperability gates.

## Historical integrated resolver replay at `24f863d`

The locked Rust 1.99.1 workspace suite passed 975 tests across 85 test groups
with zero failures; 12 specialist probes were ignored by the default command.
The focused S05/S06 replay passed twice for the 33-case DNSSEC matrix after
updating the authenticated insecure-delegation peer-work expectation to
reflect one fewer DNSKEY lookup from response-local reuse. Both runs retained
the exact typed replies and ordered traces. The signed-negative replay also
passed in an isolated namespace. This is candidate evidence, not independent
review or S05 acceptance. The [iterative unsolicited-ECS replay](resolver-iterative-unsolicited-ecs-native-24f863d-pair.json)
passed twice after the comparator update was committed. Both runs used five
distinct daemon and peer processes, returned four cold peer requests, zero
warm requests and one after expiry for each validation profile, and rejected
all six mutation controls. The records bind to source `a97327a`, the runtime and
probe executables used for that replay.

## Integrated BIND replay at `f81a7e3`

The [IPv6 DoT and DoH report](pq-dnssec-bind-ipv6-f81a7e3.json) covers
64 algorithm-18 trials. The [iterative report](pq-dnssec-bind-iterative-f81a7e3.json)
binds seven paired scenarios to the same daemon and BIND executables.
See the [parent DS observations](pq-dnssec-bind-live-parent-ds-f81a7e3.json)
and [iterative ECS comparison](resolver-iterative-unsolicited-ecs-native-f81a7e3-pair.json).
The [algorithm](pq-dnssec-algorithms-726bd27.json) and
[policy](pq-dnssec-policy-726bd27.json) suites use the updated replay peer
at `726bd27`. The [handoff](ETCHDNS-FORWARDING.md#reproduction-and-review)
explains the lockfile change and the remaining acceptance work.
