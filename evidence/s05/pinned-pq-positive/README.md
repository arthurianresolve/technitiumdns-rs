# Pinned-original positive DNSSEC algorithm comparison

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
24 stock and observer processes.
Across 36 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../SIGNED-ROUTES-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The following sections describe the original capture.

Q044, case `S05-PQ-DNSSEC-001`. The original capture used `cfbf2998`.
This fills the original algorithm-support baseline for six positive chains.
It does not approve any deviation or accept S05.

## Observations

Each profile ran twice in fresh original, stock Rust and instrumented Rust
processes, each in a loopback-only network namespace. The native default
route validates DNSSEC. Each trial sends cold, warm and then CD queries with
DO set and a same-process local-authority control. The original is
DnsServer `9c16176002f17d88a255180d2668169411dc39e7` with TechnitiumLibrary
`e977ca5c56e0eda080b17fcd6eb4291c108be7db`, .NET SDK 10.0.405/runtime 10.0.16.

All replies return NOERROR and A `192.0.2.1`, preserving every supplied A
signature. Client TTLs are independently audited within 55–60 seconds; exact
TTL equality is not asserted. Stock and observer typed results agree.

| Profile | Original AD: cold / warm / CD | Rust AD: cold / warm / CD | Cold peer exchanges: original / Rust |
| --- | --- | --- | --- |
| Ed25519 (15) | set / set / set | set / set / set | 8 / 8 |
| P-384 (14) | set / set / set | set / set / set | 8 / 8 |
| ML-DSA-44 (18) | clear / clear / clear | set / set / set | 8 / 10 |
| MTL-ML-DSA-44 (19) | clear / clear / clear | set / set / set | 8 / 10 |
| Dual 15+18, mixed DS | clear / set / set | set / set / set | 10 / 10 |
| Dual 15+18, PQ-only DS | clear / clear / clear | set / set / set | 8 / 10 |

The fixture supplies EDE 0 with empty text on its A response. Both servers
forward it cold and omit it warm/CD. The original additionally emits EDE 1
with text `lab.example.com` on cold algorithm-18, algorithm-19 and PQ-only-DS
replies. These profiles retain A as Insecure and DS as Secure, and never query
the child DNSKEY. The mixed-DS original retains A, both DNSKEY records and
both DS records as Secure despite cold AD being clear. Classical controls
retain A, DNSKEY and DS as Secure.

Warm and CD reads add zero peer exchanges. Rust retains one fresh, secure,
checked global entry with TTL 60, no scope indexes, failure or flight entries,
and the same byte reservation on all reads. Observer events are `publish`,
`warm`, `checked`; CD lookup is unchecked but selects the already checked
entry. AD on this CD read therefore differs from the unchecked cold
[CD/ECS schedule](../checked-ecs-routes/README.md).

There are 36 target trials, 72 distinct target/peer PIDs, 108 workload replies,
36 local-authority controls, 288 independent fixture responses and 312
independent signature checks. Direct state includes 36 original cache
observations and 36 native observer snapshots. Total peer exchanges are 100
original, 112 stock and 112 observer. The [comparison](comparison.json)
records differences separately: 20 AD, six EDE and 18 cumulative peer-count
fields among 36 original/stock reply pairs.

## Fixture independence and provenance

The project-owned fixture peer supplies development-only DNS wire. Before
each target starts, eight full TCP responses are independently checked:
leaf A, four DNSKEY RRsets and three DS RRsets. dnspython 2.9.2 verifies
classical signatures; cryptography 51.0.1 verifies ML-DSA-44; MTL-LDNS 1.9.2
verifies algorithm 19. Root-key and every DS match are checked. Ordinary
profiles have eight verified signatures and dual profiles have ten. The
MTL-LDNS shared-library digest is pinned in [inputs](inputs.json).

The earlier peer build at `b7df76cd4401d30a462ecb566f15c07341e9eb4c` uses Rust/Cargo
1.99.1, the standalone locked manifest, offline validation features and
both UDP and TCP. Its runtime/probe trees match the capture source; binary
SHA-256 is `09700ba1efe55f22802d71e48516fa66101800a6ded6fb7488e93787ee5bcf3a`.
The normalized [original](original.json), [stock](stock.json) and
[observer](observer.json) records bind source, binaries, lockfiles, loaded
assemblies, query/reply digests, namespaces and process identities. The
Rust replay used the newly built validation peer `34aeb040…`. All 24
new trials passed the independent raw signature and packet audit.

The common Ed25519 control matches all six replies and 16 ordered peer
observations from the frozen [original parent](../resolver-validation-reference.json),
converting textual query types to IANA integers. The client schedule is
hash-bound to the parent inputs. The raw auditor also checks full client and
peer RRsets, retained signatures, UDP-to-TCP fallback, prefix event counts,
trust XML and the exact compiled original runner source.

The initial MTL verifier wrapper omitted the library's required ladder-cache
initialization and crashed before the original algorithm-19 target started.
Commit `d0653fc3` repairs initialization. That rejected run is retained
privately. Two native pilots also preceded the parent comparator's
integer/text query-type correction. Both native roles were recaptured after
the original controls passed; only the unsuffixed qualified captures feed
these records. Raw wire, generated keys and configurations remain outside Git.

## Verification and limits

Ordinary offline verification requires no cryptographic capture libraries:

```sh
python3 tools/reference/verify_pinned_pq_positive.py
python3 -m unittest discover -s tools/reference -p test_pinned_pq_positive.py
python3 tools/reference/verify_evidence.py
```

Optional capture uses [capture_pinned_pq_positive.py](../../../tools/reference/capture_pinned_pq_positive.py)
with `capture --role original|stock|observer`, separate output folders, a
locked peer build manifest, the pinned LDNS library, original DLL directory
or native build manifest, and an observer source checkout for the observer
role. The [raw auditor](../../../tools/reference/audit_pinned_pq_positive.py)
uses `RAW_ROOT --ldns-library LIBRARY`; it verifies archived signatures at a
recorded-signature-valid time. Live capture checks validity at capture time.

Eight offline mutation tests reject missing algorithm verification, changed
AD/EDE, equal-count child-DNSKEY substitutions, altered checked-CD cache
selection, changed parent controls, source/build substitutions, process reuse
and loaded-assembly drift. All 36 raw trials passed independent audit.

The topology is TCP client to one default validating route with a UDP/TCP
logging relay and synthetic peer. No ECS, TLS, iterative route, named child
anchor, negative proof, invalid signature, mismatched DS, rollover,
ladder-context transitions or strict PQ policy is exercised here. Those comparisons, applicable structural
coverage and independent decisions remain open in the
[adjudication queue](../COMPATIBILITY-ADJUDICATION.md). No service limit or
performance acceptance is inferred.
