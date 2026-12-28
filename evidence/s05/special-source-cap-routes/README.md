# Combined ECS source classification and capped replies

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
2,688 stock and observer processes.
Across 4,032 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../ECS-ROUTE-REPLAY-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The following sections describe the original capture.

Case `S05-ECS-001`, Q043. Source `bf0cdbd5`. One campaign combines 26 inferred
source classes and IPv4/IPv6 capped-echo profiles across all 12 native
positions: default, conditional and named routes over UDP/TCP/DoT/HTTP2-DoH,
with validation off/on and two repetitions. This supplies the remaining
declared source-class and capped-reply route evidence. All compatibility
decisions remain pending.

## Source classes and observed disclosure

For inference, three UDP client queries carry **no ECS**: left cold, left
warm, then a different source. Main IPv4/IPv6 caps are /32 and /64. The peer
returns `.84` for no ECS or the left prefix and `.85` for the right prefix.
This exposes the effect of suppressing inference on cross-source cache reuse.
All client replies omit ECS. Original full-width IPv4 cache scopes render
without `/32`; comparisons canonicalize them as host networks while retaining
the actual text in reports.

| Source classes | Original inferred ECS | Rust inferred ECS |
| --- | --- | --- |
| Loopback IPv4; RFC 1918 10/8, 172.16/12 and 192.168/16; CGN; IPv4 link-local; IPv6 ULA and link-local | Absent | Absent |
| 0/8; all three TEST-NET ranges; IPv4 benchmarking, protocol assignments, `.9`/`.10` anycast exceptions, 192.88.99/24 and reserved 240/4 | Present | Absent |
| IPv6 documentation, Teredo, benchmarking and both ORCHID classes | Present | Absent |
| Public IPv4/IPv6 controls, public CGN boundary controls and IPv6 6to4 | Present | Present |

These labels identify the tested addresses and existing policies. Exact
addresses and independently expected original/native disclosure are frozen
in [inputs](inputs.json); no classification policy is approved here.

On 14 differing classes, original replies are `.84,.84,.85`; Rust reuses the
unscoped `.84` for all three clients. Both keep the first repeat warm.
The original retains two scoped A objects when it infers two prefixes;
Rust retains one unscoped object when it suppresses inference. Positive
controls retain both native scoped objects and emit the expected prefixes.
Direct snapshots verify actual warm selection, source keys, indexes and
byte charges.

## Capped replies in the same campaign

Two additional profiles repeat one explicit client prefix. IPv4 requests
/32, caps upstream at /24 and receives reported scope /32. IPv6 requests
/64, caps at /56 and receives reported /128. Each runs cold and twice warm.

| Field | Original | Rust |
| --- | --- | --- |
| Cold source | Capped /24 or /56 | Client /32 or /64 |
| Cold reported scope | /32 or /128 | Same |
| Warm source | Client /32 or /64 | Same |
| Warm reported scope | Stored /24 or /56 | Peer-reported /32 or /128 |
| Additional warm work | Zero | Zero |

The native observer preserves client source, capped upstream key, effective
covering network and reported scope separately. The selected object and its
byte reservation remain unchanged through both warm reads.

AD follows validation. The peer supplies independently verified Ed25519
signatures only in validating profiles; both targets retain them. The
original clears response DO when validation is off; Rust preserves client DO.
For TCP/TLS, the original uses one selected-upstream session. Rust uses one
for a single fill and two when inference emits two distinct prefixes. TLS
uses 1.3, `h2` on DoH and no negotiated ALPN on DoT.

For validating inference, initial work is eight queries in both targets.
For a new emitted prefix, the original adds one leaf request and Rust adds
eight queries. Suppressed prefixes reuse the global answer without another
request. The main totals happen to be **6,912 peer exchanges per role**:
suppression savings and extra native validation work offset in this workload.
There are still 768 per-reply work differences. Equal totals are not parity,
performance equivalence or an acceptance result.

## Controls, provenance and shared auditing

[Original parent comparison](parent-comparison.json) ·
[Field comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_special_source_cap.py) ·
[Offline verifier](../../../tools/reference/verify_special_source_cap.py) ·
[Raw auditor](../../../tools/reference/audit_special_source_cap.py)

There are **4,036 target processes**, 12,106 workload replies, 4,036 local
synthetic-authority controls and 2,688 native competing-route controls.
Direct state includes 4,042 original observations and 5,376 native snapshots:
4,032 workload snapshots plus 1,344 route controls. The 1,344 paired profiles
contain 4,032 replies. Differences are 672 addresses, 2,016 DO fields, 288 ECS
fields and 768 cumulative peer counts. Stock/observer typed results and work
agree; client TTL differences are at most one second within frozen bounds.

Before the main campaign, four original controls matched all ten client
requests/replies from the frozen [benchmark](../resolver-ecs-benchmark-distinct-reference.json)
and [IPv6 cap](../resolver-ecs-v6-cap-wire-reference.json) parents byte for
byte. The raw auditor also checks six ordered peer exchanges after verifying
correlation and normalizing only transaction IDs. Direct cache state and
loaded assemblies match. Legacy benchmark caps remain /24; the main source
matrix uses /32 so small fixed ranges can demonstrate distinct source keys.
Ports and disposable endpoint addresses are adapted explicitly.

A two-way loopback preflight received packets from all 52 declared source
addresses, including 0/8, reserved IPv4 and scoped IPv6 link-local sources.
The collector binds those actual source sockets in fresh loopback-only
network namespaces on VM108. Upstream sockets are IPv4; client sockets and
ECS use the declared family. No live DNS service is involved. Initial
original and native pilots confirmed the less familiar source/echo paths.
Pilots are retained privately and excluded from qualified matrix counts.

The original remains DnsServer `9c16176002f17d88a255180d2668169411dc39e7`
with TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`, .NET SDK
10.0.405/runtime 10.0.16. Reports verify all four loaded assemblies, runner
source and binary. Original conditional/named counterparts use its forwarder
zone primitive. Native named routes prove precedence over live default and
rule controls. No Advanced Forwarding app is used.

Stock and observer reuse separate locked Rust 1.99.1 fixture-root builds;
complete runtime objects matched `68700e9` at capture time. Reports bind
source, binaries, lockfiles, toolchain, namespaces and observer identities.
Every target has independently generated synthetic trust material.

The common raw auditor gained explicit required/absent/optional ECS contracts
and a separate independent query builder. Existing callers retain the strict
required-ECS default. Before this campaign, 290 older broad-expiry and 584
shorter-source trials reproduced through the updated auditor. All 4,036 new
trials then passed independent fixture-chain, returned-signature, full
peer/client RRset, actual prefix work, trust XML, compiled source, loaded
identity and actual configuration checks. Eight offline tests reject lost
source classes, disclosure changes, cap/scope conflation, wrong cross-source
answers, incorrect cache selection/accounting and source/control drift.
Raw packets, keys, certificates and generated configuration remain outside Git.

At merge `ffa303bd`, the full offline verifier passed **790 tests**, including
the newer S03 controls. The API-plan check passed against the pinned upstream
with `--server`. All 13 synthetic JSON documents parsed; privacy-pattern and
linked-file checks passed. These checks do not approve compatibility deviations.

```sh
python3 -B tools/reference/verify_special_source_cap.py
python3 -B -m unittest discover -s tools/reference -p test_special_source_cap.py
python3 -B tools/reference/verify_evidence.py
# Development environment with retained private sidecars and capture libraries:
python -B tools/reference/audit_special_source_cap.py LOCAL_RAW_ROOT
```

This campaign qualifies its listed source classes and cap profiles in one
view. It does not qualify every address, trusted-proxy source claims, view
reconfiguration, other scope/RRset combinations, IPv6 upstream denial/view
profiles, load, structural coverage or slice acceptance. The reusable work
and separate closure conditions are recorded in the [synergy assessment](../EVIDENCE-SYNERGIES.md).
