# DNSSEC validation replay at `c1ee97d7`

The locked Rust 1.99.1 candidate at `c1ee97d7c64fa59f0283b5e81ceeb27aa713f012`
ran the [42 algorithm workloads](pq-dnssec-algorithms-c1ee97d.json)
and [55 policy scenarios](pq-dnssec-policy-c1ee97d.json) twice each in
isolated loopback namespaces. The two suites used four test processes
and the same fixture-root daemon. Their typed case summaries matched the
[previous Rust replay](DNSSEC-REPLAY-0FFDC971.md).

| Independent peer or fixture | Checked observations |
|---|---|
| [MTL forks](pq-dnssec-mtl-forks-c1ee97d.json) | 60 direct and 24 downstream replies |
| [ZSK rollover](pq-dnssec-mtl-rollover-c1ee97d.json) and [KSK transition](pq-dnssec-mtl-ksk-c1ee97d.json) | Two five-phase ZSK runs and 144 replies across four KSK trials |
| [BIND IPv6](pq-dnssec-bind-ipv6-c1ee97d.json) and [iterative parent DS](pq-dnssec-bind-iterative-c1ee97d.json) | 64 encrypted and 14 iterative trials. The iterative trace matched its retained fixture and observations before compaction. |
| [PowerDNS authority](pq-dnssec-powerdns-authority-c1ee97d.json) and [recursor](pq-dnssec-powerdns-recursor-c1ee97d.json) | 18 authority trials and 444 replies across ten paired scenarios |
| [Cross-zone run A](pq-dnssec-cross-zone-c1ee97d-a.json) and [run B](pq-dnssec-cross-zone-c1ee97d-b.json) | 120 typed replies and matching peer requests |

The first PowerDNS version checks exited with status 127 before either
suite started. Both passed after the pinned local library directories
were added to the loader path. Those failed launches contributed no trials.
The [cross-zone checker](../../tools/reference/verify_cross_zone_dnssec.py)
verified both complete runs, including their peer requests.

The [DO and signed-negative checks](do-signature/README.md#replay-at-c1ee97d7)
also used the policy build. The algorithm and policy comparisons retain
the original case expectations and verify that the complete case lists
match the preceding replay.

The [offline gate](../../tools/reference/verify_evidence.py) checks historical
digests, source and binary identities, case results and peer work. These
are candidate observations for `S05-PQ-DNSSEC-001` and `S05-PQ-DNSSEC-002`.
Matched Technitium comparisons, independent acceptance and authoritative
PQ signing remain open.
