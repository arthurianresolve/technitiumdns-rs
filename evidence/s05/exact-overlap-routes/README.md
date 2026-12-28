# Exact-source, overlap and DO/AD query forms

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
768 stock and observer processes.
Across 2,112 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../ECS-ROUTE-REPLAY-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The following sections describe the original capture.

Case `S05-ECS-001`, Q043/Q044. Capture source `106ac0e4`. The campaign covers
all 12 native positions: default, conditional and named routes over
UDP/TCP/DoT/HTTP2-DoH. Both client/ECS families, validation off/on, DO-set and
DO-clear queries run twice in fresh processes. Every main profile ends with
a warm DO-clear, AD-set request. Compatibility decisions remain pending.

## Exact-source eligibility and fallback

The five inherited phases prime an exact-source entry, reuse it, prime a
shorter exact-source entry, request a host prefix, then repeat the first
prefix. IPv4 uses sources /24, /23 and /32 with maximum /25; IPv6 uses /56,
/55 and /128 with maximum /57. The first two peer reports are /25 or /57,
and the covering report is /24 or /56.

| Observation | Pinned Technitium | Rust |
| --- | --- | --- |
| Reuse the initial exact source | `.12`, stored /24 or /56 scope | `.12`, original /25 or /57 report |
| Host source after the two exact fills | Reuse shorter `.13` without peer work | Fetch covering `.14` |
| Repeat the first source with all objects retained | Shorter `.13` | Covering `.14` |
| Direct retained A objects | Two prefix-tagged objects | Two `ExactSource` objects and one `Covering` object |

Native snapshots keep the original client prefix, outgoing capped key,
effective network, reported scope and selection distinct. The covering
object and the first exact object share a network but retain different
source keys. Warm selection chooses the covering object while preserving
both exact objects and their byte charges. The AD-request control stays warm.

## Narrow-first overlap

The wire parent supplies a /24 answer and an overlapping /16 answer through
an address outside the /24. IPv6 extends this to /56 and /48. The next read
is inside both; the final ordinary read is outside the narrow entry.

Both implementations demonstrably retain two live answers before selection.
Technitium chooses broader `.16` inside the overlap; Rust chooses narrower
`.24`. Both return `.16` outside it. All these warm reads, including the
AD-request control, add zero peer work. This extends narrow-first selection
to DO-clear and nonvalidating forms; it supplies no new reverse-insertion,
cross-view or expiry evidence.

## AD follows a different request contract

All queries have CD clear. The ordinary forms also have request AD clear.
The peer supplies independently verified Ed25519 data when validation is on.
Both implementations retain secure state; response signatures follow client
DO, including their omission on the final AD-request control.

| Validated query form | Technitium cold | Technitium warm | Rust |
| --- | --- | --- | --- |
| DO=1, AD=0 | AD set | AD set | AD set |
| DO=0, AD=0 | AD set | AD clear | AD clear cold and warm |
| DO=0, AD=1 control | Not exercised cold | AD clear | AD set warm |

Rust already renders AD as secure data with either request DO or request AD.
The live capture/verifier and mutation controls exercise this existing
behavior. Existing [Rust render tests](../../../crates/tdns-resolver/src/reply.rs)
provide secure DO-set and CD diagnostic AD controls; the new live daemon
campaign supplies the DO-clear and explicit AD-request observations. No new
Rust unit-test coverage is claimed. `S05-ECS-AD-REQUEST` records the difference under
[RFC 4035 §3.2.3](https://www.rfc-editor.org/rfc/rfc4035.html#section-3.2.3);
independent review remains pending. With validation off, all responses clear
AD. Technitium also clears response DO; Rust preserves client DO. No cold
AD-set request, CD combination, invalid proof or other RRset is credited here.

## Independent controls, work and provenance

[Inputs](inputs.json) · [Parent comparison](parent-comparison.json) ·
[Field comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_exact_overlap.py) ·
[Verifier](../../../tools/reference/verify_exact_overlap.py) ·
[Raw auditor](../../../tools/reference/audit_exact_overlap.py)

Before qualified replay, 18 original processes reproduced two independent
parents. Six client exchanges matched the frozen unsigned
[overlap parent](../resolver-ecs-overlap-live-reference.json) byte for byte;
four ordered peer exchanges match after transaction-ID normalization.
Eighty signed exact-source replies match the
[typed parent](../resolver-original-signed-ecs-5de1604.json), including
per-process peer order/counts, selected data, public scope, retained A state
and loaded assemblies. TTL differences are bounded to two seconds. That
historical exact parent has no client packet hashes, so no byte comparison
is claimed for its 80 replies. All new control packets receive a full audit.

The historical exact parent used two isolated original processes for its
two labelled views. These controls preserve both data sets in separate fresh
processes; they do not establish management-view integration. Disposable
upstream endpoints change from IPv6 to IPv4 and client sockets follow the
declared ECS family. Conditional/named original counterparts use the core
forwarder-zone primitive; no Advanced Forwarding app is used.

There are **1,170 target processes**, 6,422 workload replies, 1,170 synthetic
local-authority controls and 768 native competing-route controls. Direct
state includes 2,198 original observations and 2,496 native snapshots:
2,112 workload snapshots plus 384 route controls. The 384 paired profiles
contain 2,112 replies. Differences are 384 AD fields, 768 selected addresses,
432 DO fields, 960 ECS fields and 1,056 cumulative peer counts.

For validating exact-source profiles, original cumulative peer counts are
`[8,8,9,9,9,9]` versus Rust `[8,8,16,24,24,24]`. For overlap they are
`[8,9,9,9,9]` versus `[8,16,16,16,16]`. Main totals are 2,112 original and
4,320 Rust exchanges. These are work counts, not load or speed measurements.
Stock and observer typed outputs and work agree; client TTL differences are
at most one second within frozen bounds.

The pinned originals remain DnsServer
`9c16176002f17d88a255180d2668169411dc39e7` and TechnitiumLibrary
`e977ca5c56e0eda080b17fcd6eb4291c108be7db`, .NET SDK 10.0.405/runtime 10.0.16.
Reports bind all loaded assemblies, runner source and binary, independently
generated trust material, locked Rust 1.99.1 stock/observer builds, complete
runtime objects, observer source, namespaces and input manifests. Runtime
objects matched `68700e9` at capture time. TCP/TLS uses one original session
and two or three native sessions according to the number of fills. TLS uses
1.3, `h2` on DoH and no negotiated ALPN on DoT.

Every process runs in a fresh loopback-only namespace on VM108. Upstream
sockets are IPv4; client sockets and explicit ECS use both declared families.
Private pilots are excluded from all qualified counts. Raw packets, generated
keys/certificates and configuration remain outside Git. Ten offline tests
check matrix completeness, parent boundaries, AD/DO inputs and replies,
proof visibility, actual selection, source-key separation, work and charges.

All **1,170 trials passed raw auditing** of client/peer RRsets, independent
chains and signatures, actual AD/DO inputs, peer work, loaded/compiled
identities, trust XML, native configuration and direct cache state. At merge
`26dc1619`, the full offline verifier passed **811 tests**, including the newer
S03 caller-attribution controls. The API-plan check passed against the pinned
upstream with `--server`; all 13 synthetic JSON documents parsed and privacy
patterns and linked-file checks passed. No deviation was approved.
The later S03 observer update at `34c96134` was merged and checked with the
complete current S03 verifier and all nine new slice-pattern tests. The
1,170 exact/overlap trials also verified against that merged runtime.

```sh
python3 -B tools/reference/verify_exact_overlap.py
python3 -B -m unittest discover -s tools/reference -p test_exact_overlap.py
python3 -B tools/reference/verify_evidence.py
# Development environment with retained sidecars and capture libraries:
python -B tools/reference/audit_exact_overlap.py LOCAL_RAW_ROOT
```

This closes the stated exact-source query-form evidence gap. It supplies
additional narrow-first overlap and validation-work evidence. Reverse-order
DO-clear overlap, actual cross-view transitions, IPv6 upstreams, load,
structural coverage and S05/S06 acceptance remain separate obligations.
