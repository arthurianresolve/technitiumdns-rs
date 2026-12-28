# Broad-first publication with two held cold requests

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
The [trial observations](witnesses-0ffdc971.json.gz) accompany the reports.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) and
[trial observations](witnesses-a7330b6f.json.gz) cover 384 stock and observer processes.
Across 960 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../ECS-ROUTE-REPLAY-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The following sections describe the original capture.

Case `S05-ECS-001`, Q043/Q044. Capture source `98aaac3c`. Two cold requests
reach the peer before either reply is released. The broad answer is released
and observed first, then the narrow answer. This creates two actual retained
answers in broad-first order even though an ordinary sequential broad-first
lookup can satisfy the second query from cache.

The campaign covers all 12 native positions: default, conditional and named
UDP/TCP/DoT/HTTP2-DoH routes, both client/ECS families, validation off/on,
DO-set/DO-clear forms and two repetitions. Main profiles finish with inside,
outside and AD-request warm reads. Compatibility decisions remain pending.

## Observed publication and selection

| Phase | Pinned Technitium | Rust |
| --- | --- | --- |
| Both leaf requests held | Both have reached the peer | Both have reached the peer |
| Broad reply released | One broad A object observed before narrow release | One broad entry, one other flight still pending |
| Narrow reply released | Both scoped A objects retained | Both entries retained; no flight remains |
| Warm read inside both scopes | Broader `.16` or `.48` | Narrower `.24` or `.56` |
| Warm read outside the narrow scope | Broader answer | Broader answer |
| Additional warm peer work | Zero | Zero |

IPv4 uses overlapping /16 and /24 scopes; IPv6 uses /48 and /56. Native
snapshots retain both keys, scope indexes, reported scopes and byte charges.
They identify the selected narrow object inside the overlap and the broad
object outside it. All three warm reads preserve the reservations.

For validating profiles, the first client reply follows eight completed peer
exchanges but **nine arrivals**: the narrow query is still held. Final counts
are nine original versus 16 native exchanges. Nonvalidating profiles have
one completion/two arrivals initially and two final exchanges in both targets.
Arrivals and completed exchanges are separate observations throughout.

AD and signature shaping reproduce `S05-ECS-AD-REQUEST`: original DO-clear
cold replies set AD when validated, while ordinary warm replies and warm
AD-set requests clear it. Rust follows the request DO-or-AD preference for
secure data. Both omit signatures with DO clear. Nonvalidating replies clear
AD; original also clears response DO while Rust preserves client DO.

## Packet-free ordering witnesses

[Publication order](publication-order.json) binds all 580 trials to their
source commit, process, raw-capture digest and packet hashes. Each witness
retains the relative positions of sends, arrivals, held leaves, releases,
completed exchanges, client replies and original cache observations.

The offline checker requires both arrivals before the broad release, the
broad client reply before narrow release, and both cold publications before
warm reads. Original state is observed in the first held window. Native
snapshots independently show one retained entry/one pending flight followed
by two entries/no pending flight. Every reported prefix count is reconciled
with the event order. Raw packets remain private.

The TCP/TLS fixture returns to its reader while a leaf is held, allowing
multiple DNS frames or HTTP/2 streams on one connection. Original TCP/TLS
profiles use one session; native profiles use two. The retained connection
and exchange records bind the response sinks to their actual requests.
These observations support this controlled schedule, without load,
disconnect-race, cancellation or session-capacity credit.

## Controls and qualification

[Inputs](inputs.json) · [Parent comparison](parent-comparison.json) ·
[Field comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_broad_first.py) ·
[Verifier](../../../tools/reference/verify_broad_first.py) ·
[Order checks](../../../tools/reference/broad_first_order.py) ·
[Raw auditor](../../../tools/reference/audit_broad_first.py)

Four fresh original controls match all 12 client exchanges from the frozen
[IPv4](../resolver-ecs-overlap-concurrent-reference.json) and
[IPv6](../resolver-ecs-v6-overlap-concurrent-reference.json) parents byte for
byte. Eight ordered peer exchanges match after transaction-ID normalization;
final scoped A state agrees within the declared TTL bounds. The collector
explicitly orders the two initial sends and witnesses both arrivals. Original
conditional/named counterparts use the core forwarder-zone primitive; no
Advanced Forwarding app is used.

There are **580 qualified target processes**, 2,892 workload replies, 580
synthetic local-authority controls and 384 native competing-route controls.
Direct state includes 972 original observations and 1,152 native snapshots:
960 workload snapshots plus 192 route controls. The 192 paired profiles
contain 960 replies. Differences are 192 addresses, 192 ECS fields, 192 AD
fields, 192 DO fields and 384 each for arrivals and completed peer counts.
Main peer totals are 1,056 original and 1,728 Rust exchanges. These counts
are functional evidence, with no speed or load claim. Stock/observer typed
results and work agree; client TTL differences are at most one second within
frozen bounds.

Initial signed development pilots exposed a reused generator's `narrow`
alias replacing the narrow leaf with broad data when the order changed.
Reply-content checks rejected those pilots despite valid signatures. The
new fixture preserves labels directly and verifies each leaf's declared
address, TTL and chain before use. Source `691fabe1` records the initial
producer; `98aaac3c` records the correction. Initial pilots lack complete
capture manifests and remain private, outside qualified counts. The earlier
four-control batch is also retained privately and excluded. Corrected
pilots passed all independent reply/work/state contracts; the four original
controls were captured again before qualified replay. Mutation tests reject
the observed broad/narrow payload substitution.

Actual-route configuration checks are shared with the prior exact/overlap
auditor through [one helper](../../../tools/reference/audit_route_settings.py).
The extracted predicates also passed a fresh raw audit of all 1,170 previous
exact/overlap trials. The common packet/signature auditor remains unchanged.

Original pins remain DnsServer `9c16176002f17d88a255180d2668169411dc39e7`
and TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`, .NET SDK
10.0.405/runtime 10.0.16. Reports bind loaded assemblies, compiled source and
binaries, independently generated trust material, locked Rust 1.99.1 builds,
complete runtime objects and observer identities. Runtime objects remain
unchanged from `68700e9`. TLS uses 1.3, `h2` on DoH and no negotiated ALPN on
DoT. Each process runs in a fresh loopback-only namespace on VM108, with IPv4
upstreams and the declared IPv4/IPv6 client/ECS family. Raw packets, generated
keys/certificates and configuration stay outside Git.

All **580 qualified trials passed full raw auditing**, including packet
correlation, independent signatures, fixture values, configuration, compiled
identities and publication order. All ten offline controls passed. At
`9697e84f`, the full offline verifier passed **830 tests** with exit zero. The
API-plan check passed against the pinned upstream with `--server`; all 14
synthetic JSON documents parsed and packet/privacy-pattern and linked-file
checks passed. No compatibility deviation was approved.

```sh
python3 -B tools/reference/verify_broad_first.py
python3 -B -m unittest discover -s tools/reference -p test_broad_first.py
python3 -B tools/reference/verify_evidence.py
# Development environment with retained sidecars and capture libraries:
python -B tools/reference/audit_broad_first.py LOCAL_RAW_ROOT
```

This supplies the remaining DO-clear reverse-insertion route evidence for
`S05-ECS-LONGEST`. Actual cross-view overlap, management reconfiguration,
remaining Q043 source combinations, IPv6 upstreams, load, structural coverage
and S05/S06 acceptance remain separate obligations.
