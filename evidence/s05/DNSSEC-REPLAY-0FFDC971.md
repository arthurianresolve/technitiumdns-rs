# DNSSEC validation replay at `0ffdc971`

The locked Rust 1.99.1 candidate at `0ffdc97148893ce0499b3dc5fa8cf8a618eeeaee`
ran the [42 algorithm workloads](pq-dnssec-algorithms-0ffdc97.json)
and [55 policy scenarios](pq-dnssec-policy-0ffdc97.json) twice each in
isolated loopback namespaces. The two suites used four test processes
and the same fixture-root daemon. Their typed case summaries matched the
[previous Rust replay](PQ-DNSSEC-REFRESH-EFBA5055.md).

| Independent peer or fixture | Checked observations |
|---|---|
| [MTL forks](pq-dnssec-mtl-forks-0ffdc97.json) | 60 direct and 24 downstream replies |
| [ZSK rollover](pq-dnssec-mtl-rollover-0ffdc97.json) and [KSK transition](pq-dnssec-mtl-ksk-0ffdc97.json) | Two five-phase ZSK runs and 144 replies across four KSK trials |
| [BIND IPv6](pq-dnssec-bind-ipv6-0ffdc97.json) and [iterative parent DS](pq-dnssec-bind-iterative-0ffdc97.json) | 64 encrypted and 14 iterative trials. The iterative trace matched its retained fixture and observations before compaction. |
| [PowerDNS authority](pq-dnssec-powerdns-authority-0ffdc97.json) and [recursor](pq-dnssec-powerdns-recursor-0ffdc97.json) | 18 authority trials and 444 replies across ten paired scenarios |
| [Cross-zone run A](pq-dnssec-cross-zone-0ffdc97-a.json) and [run B](pq-dnssec-cross-zone-0ffdc97-b.json) | 120 typed replies and matching peer requests |

The first PowerDNS launch lacked a required library path. A separate
cross-zone pair failed strict repetition because one cold Recursor read
of `address-classic.pq.test.` included an extra UDP root NS request.
Both runs were excluded. A new complete pair passed the unchanged
[comparison](../../tools/reference/verify_cross_zone_dnssec.py). The
extra request remains an observation about repeatability.

The [offline gate](../../tools/reference/verify_evidence.py) checks historical
digests, source and binary identities, case results and peer work. These
are candidate observations for `S05-PQ-DNSSEC-001` and `S05-PQ-DNSSEC-002`.
Matched Technitium comparisons, independent acceptance and authoritative
PQ signing remain open.
