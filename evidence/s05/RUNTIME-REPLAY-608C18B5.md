# Resolver replay after the resource reporting change

The [forwarding build](integrated-forwarder-608c18b5/README.md) at `608c18b5`
and the stale-referral build at `13a8b0b8` share the same runtime inputs.
The [offline verifier](../../tools/reference/verify_evidence.py) checks
each producer, preserves the [earlier replay](RUNTIME-REPLAY-06127C1F.md)
and requires the new reports to match the current runtime.

## ECS, referrals and minimized names

| Case | Observation |
| --- | --- |
| S05-ECS-001 | In [two zero-cap runs](resolver-ecs-cap-zero-native-608c18b-pair.json), a client /24 became source /0 upstream. The warm read needed no peer exchange. The [unsolicited ECS pair](resolver-iterative-unsolicited-ecs-native-608c18b-pair.json) covered ten processes, both validation modes and six rejection controls. |
| S05-STALE-002 | The [cache observer](resolver-stale-referral-cache-13a8b0b.json) saw the published generation and retry survive the incomplete referral, with zero flights on stale reads. [Fresh replacement](resolver-stale-referral-recovery-13a8b0b.json) cleared the retry in both deadline orders on native UDP. |
| S05-NEG-MINIMIZED-001 | The [pre-fix daemon](resolver-iterative-nxdomain-before-eca6ffa-peer-608c18b.json) returned SERVFAIL in both validation modes. With the same peer binary, [run A](resolver-iterative-nxdomain-608c18b-a.json) and [run B](resolver-iterative-nxdomain-608c18b-b.json) covered 36 scenarios each and 360 replies in total. Nine mutation controls were rejected. |

## DNSSEC interoperability

For S05-PQ-DNSSEC-001/002, the [42 algorithm workloads](pq-dnssec-algorithms-608c18b.json)
and [55 advertised-policy cases](pq-dnssec-policy-608c18b.json) each ran twice.
Both sets retained the previous typed outcomes.

| Comparison | Verified observations |
| --- | --- |
| [BIND IPv6](pq-dnssec-bind-ipv6-608c18b.json) and [iterative parent DS](pq-dnssec-bind-iterative-608c18b.json) | 64 encrypted and 14 iterative trials. The full iterative trace and fixture hashes matched the retained reference before compaction. |
| [MTL forks](pq-dnssec-mtl-forks-608c18b.json) | 12 trials with 60 direct and 24 downstream replies. |
| [ZSK rollover](pq-dnssec-mtl-rollover-608c18b.json) and [KSK transition](pq-dnssec-mtl-ksk-608c18b.json) | Two five-phase ZSK runs and 144 replies in four KSK trials. |
| [PowerDNS authority](pq-dnssec-powerdns-authority-608c18b.json) and [recursor](pq-dnssec-powerdns-recursor-608c18b.json) | 18 authority trials and 444 replies across ten paired recursor scenarios. |
| [Cross-zone A](pq-dnssec-cross-zone-608c18b-a.json) and [B](pq-dnssec-cross-zone-608c18b-b.json) | 120 typed replies and matching peer work across the two repetitions. |

The initial cross-zone pair failed the peer-work comparison. PowerDNS
Recursor sent one additional root NS query during the first cold lookup
in the second run. Client replies agreed. Both runs were excluded and
repeated in separate concurrent loopback namespaces. The replacement pair
passed the [unchanged checker](../../tools/reference/verify_cross_zone_dnssec.py).
The discarded raw captures remain outside Git.

## Cache and signed route comparisons

The stock and observer builds used separate locked Rust 1.99.1 targets.
The following six replays used the same two fixture-root binaries.
All 760 fresh Rust processes reproduced the field comparisons against
the retained original reports. Counts below exclude original processes.

| Workload | Rust processes | Checks |
| --- | ---: | --- |
| [Zero-cap coexistence](native-zero-coexistence/README.md) | 128 | Independent expiry, source-zero selection, 1,408 signed replies and 704 observer snapshots. |
| [Scoped UDP denial](signed-zero-denial/README.md) | 32 | TTL-zero NXDOMAIN and NODATA, covered refetch and warm disjoint reads. |
| [Encrypted denial over IPv4](encrypted-zero-denial/README.md) | 192 | DoT and DoH/2, default, conditional and named routes. |
| [Encrypted denial over IPv6](ipv6-encrypted-zero-denial/README.md) | 192 | Physical IPv6 sockets, signature verification, fallback and peer attribution. |
| [CD and checked queries](checked-ecs-routes/README.md) | 192 | Valid and altered signatures, 12 route positions and direct cache state. |
| [Positive DNSSEC](pinned-pq-positive/README.md) | 24 | Six chains twice per binary, including ML-DSA-44 and algorithm 19. |

The [signed-route tests](do-signature/README.md) used the integration
daemon instead. Forty-eight new Rust processes reproduced the DO and
signed-negative outcomes. The [explicit-peer comparison](RESOLVER-MULTI-EDE-BOUND.md#direct-explicit-peer-cache-state)
used two ordinary and two separately instrumented processes. All four
returned a 41,136-byte SERVFAIL with EDE codes 23, 22 and 13.

Each compressed file contains only the normalized Rust reports. The
[loader](../../tools/reference/paired_rust_reports.py) checks the compressed
digest before decoding. Keys identify stock or observer and, where applicable,
the route position. Each verifier also checks the frozen original group,
source and build identity, schedule, results and comparison summary.

These focused checks leave independent review, Q040 denial coverage and
integrated acceptance open.
