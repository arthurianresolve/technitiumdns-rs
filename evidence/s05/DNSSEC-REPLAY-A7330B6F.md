# DNSSEC interoperability after the signature-expiry correction

For Q044, the daemon at `a7330b6f` repeated all [42 algorithm workloads](pq-dnssec-algorithms-a7330b6.json)
and [55 advertised-policy cases](pq-dnssec-policy-a7330b6.json) twice in
isolated loopback namespaces. The typed results, including peer work,
matched the [prior replay](RUNTIME-REPLAY-D91AAE8D.md#dnssec-interoperability).
The [signed-cache schedules](cache-signed-a7330b6f/README.md) separately
check publication and selection.

| S05-PQ-DNSSEC-001/002 comparison | Verified observations |
| --- | --- |
| [Algorithm 19 forks](pq-dnssec-mtl-forks-a7330b6.json) | Twelve trials covered 60 direct and 24 downstream replies. The [separate replay](pq-dnssec-mtl-forks-48af38e.json) has its own build and report checks. |
| [ZSK rollover](pq-dnssec-mtl-rollover-a7330b6.json) and [KSK transition](pq-dnssec-mtl-ksk-a7330b6.json) | Two five-phase ZSK runs and 144 replies in four KSK trials. |
| [BIND IPv6](pq-dnssec-bind-ipv6-a7330b6.json) and [iterative parent DS](pq-dnssec-bind-iterative-a7330b6.json) | 64 encrypted and 14 iterative trials. The full iterative trace and fixture identities matched the retained observations before compaction. |
| [PowerDNS authority](pq-dnssec-powerdns-authority-a7330b6.json) and [recursor](pq-dnssec-powerdns-recursor-a7330b6.json) | 18 authority trials and 444 replies across ten paired recursor scenarios. |
| [Cross-zone A](pq-dnssec-cross-zone-a7330b6-a.json) and [B](pq-dnssec-cross-zone-a7330b6-b.json) | 120 typed replies and matching peer work across the pair. |

## Excluded attempts and checker controls

The first BIND executable lacked HTTPS support. Its iterative run completed
but the encrypted run failed. We repeated both with the DoH-enabled binary
from the prior replay and the same fixture-root daemon.

The initial algorithm and policy runs passed their functional assertions,
but another Cargo build replaced the daemon in the shared target during
collection. The [exporter](../../tools/reference/export_pq_dnssec_replays.py)
rejected different daemon digests across the policy runs. We set aside
both suites and repeated them with a dedicated target. The two retained
runs use matching test, daemon and peer binaries.

The offline algorithm checker accepted five malformed reports when their
digests were recomputed. The [regression](../../tools/reference/test_export_pq_dnssec_replays.py)
now rejects a wrong case ID, boolean and negative process IDs, a malformed
executable digest shared by both runs and a repeated workload. The
[integrated verifier](../../tools/reference/verify_evidence.py) also checks
the original fixed digests and recorded source revisions. These results
do not grant compatibility or independent review approval.
