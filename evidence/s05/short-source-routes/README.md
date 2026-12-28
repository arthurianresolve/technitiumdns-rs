# Shorter ECS sources and actual socket clients

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
384 stock and observer processes.
Across 480 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../ECS-ROUTE-REPLAY-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The following sections describe the original capture.

This matrix repeats the frozen covered-socket schedules over all 12 supported
native route positions: UDP, TCP, DoT and DoH/2, each with default, conditional
and named forwarding. IPv4 and IPv6 clients bind their actual synthetic
addresses inside a fresh loopback-only namespace. Both validation settings
run twice per implementation. The results preserve the original compatibility
differences; individual approval and integrated S05/S06 acceptance remain open.

[Inputs](inputs.json) · [Comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_short_source_ecs.py) ·
[Verifier](../../../tools/reference/verify_short_source_ecs.py) ·
[Raw audit](../../../tools/reference/audit_short_source_ecs.py)

The upstream sockets use IPv4. Client sockets and ECS options both use the
declared family. The IPv4 narrow/broad sources are /25 and /24; IPv6 uses
/64 and /56. The schedules retain the parent IDs, socket bindings, advertised
sources, peer answers, TTL 120 and observation interval:

- **Upper then lower:** prime the narrow `.25`, query from an outside socket
  to fetch broader `.24`, then query from the covered socket with the broader
  advertised source. Original selects `.24`; Rust selects the live narrow `.25`.
- **Lower only:** prime narrow `.25`, then query from that same covered socket
  with a shorter advertised source. Original refetches `.99` with scope zero;
  Rust selects the existing narrow `.25` without another peer query.

Before qualified Rust capture, [eight original controls](original-legacy.json)
repeat all four unsigned parent fixtures twice. All 20 client replies are
byte-identical to their frozen references, as are client queries. All 16 peer
query/response exchanges match after checking correlation and normalizing the
upstream DNS ID. Main profiles use a common independently signed owner and
request DO=1, with global and selected-route validation set equally.

| Position | Pinned original | Rust |
| --- | --- | --- |
| Default | Server default forwarder | View default, backend 0 |
| Conditional | Authoritative forwarder zone | Conditional rule, backend 1 |
| Named | Same original forwarder-zone primitive | Authoritative zone selects `blue`, backend 2 |

Positive TTL-zero controls prove that the Rust fallback default and competing
conditional rule work before the named target is selected. Workload requests
reach only the selected peer. The original's forwarder-zone mapping is not
an identical named-route implementation.

| Records | Original | Stock Rust | Native observer |
| --- | --- | --- | --- |
| Default | [original](original-default.json) | [stock](stock-default.json) | [observer](observer-default.json) |
| Conditional | [original](original-conditional.json) | [stock](stock-conditional.json) | [observer](observer-conditional.json) |
| Named | [original](original-native.json) | [stock](stock-native.json) | [observer](observer-native.json) |

There are 584 qualified processes: 576 main profiles and eight parent controls.
They record 1,460 workload replies, 584 local-authority controls, 384 route-control
replies, 500 original direct observations and 672 native snapshots. Native
snapshots include 480 workload observations and 192 route-control publications
with zero retained objects or bytes. Stock and observer typed replies agree.

| Cumulative peer requests | Original | Rust |
| --- | --- | --- |
| Upper/lower, validation off | `[1,2,2]` | `[1,2,2]` |
| Upper/lower, validation on | `[8,9,9]` | `[8,16,16]` |
| Lower only, validation off | `[1,2]` | `[1,1]` |
| Lower only, validation on | `[8,9]` | `[8,8]` |

Each main profile contributes one selected-address and ECS-scope difference:
192 of each across 480 paired replies. Cumulative peer counts differ on 192
replies. With validation off, original clears DO and omits RRSIG while Rust
preserves DO and the supplied signature: 240 differences for each field.
AD agrees and remains clear when validation is off. Every served signature
and the complete synthetic chain are independently checked.

The lower-only native snapshots show `publish,warm` with one narrow object.
The upper/lower snapshots show `publish,publish,warm`, retaining both scopes
and selecting the actual narrow answer object on the final read. Lookup
source /24 or /56 remains distinct from the stored object's /25 or /64.
Scope-index and byte accounting reconcile. Original snapshots retain both
narrow and broader objects, or narrow and scope-zero objects in the lower-only
case. Validated original snapshots also retain leaf DNSKEY and DS objects.
Native failure and in-flight maps are empty after each observation.

The observer's `eligible` field calls `Cached::eligible(limits)` and describes
lifetime eligibility. It does not report socket coverage. The bound client,
controlled cold peer work, retained scopes and warm answer identity jointly
establish which entry was usable by each request.

All qualified records bind source `6d819796`, runner overlays, actual loaded
assemblies, full native runtime objects and the existing locked Rust 1.99.1
fixture-root builds. Original SDK 10.0.405 runs on recorded .NET 10.0.16.
The development environment records Python 3.13.5, dnspython 2.9.2,
cryptography 51.0.1, h2 4.3.0 and OpenSSL 3.5.10. Fresh public signing material
is retained privately for independent raw verification even on nonvalidating
profiles. Private keys, certificates, raw captures and configuration stay out
of Git; the offline verifier requires none of those dependencies.

The first IPv6 pilot at `d2880f1b` failed because the disposable runner's
unused IPv4 client attempted to connect to its IPv6 listener. `54abd2c0`
corrected the client family. An attempted public-material recapture at
`cedf5724` then exhausted disk space while duplicating reference assemblies.
Those incomplete attempts receive no qualification credit. Their local raw
directories remain retained, including the `-disk-full` suffix. Qualified
`6d819796` captures share hash-checked immutable assemblies by hard link while
keeping each generated root-anchor file separate. The audit checks the shared
runner and each trial's actual trust-anchor contents.

```sh
python3 -B tools/reference/verify_short_source_ecs.py
python3 -B tools/reference/verify_evidence.py
# Development environment only, against retained private sidecars:
python -B tools/reference/audit_short_source_ecs.py LOCAL_RAW_ROOT
```

This closes the direct-state gap for the two live socket-client schedules
across the declared routes and validation settings. The
[outside-client expiry extension](../expired-short-source/README.md) now repeats
that control at all 12 positions. The [covered-client expiry extension](../expired-inside-source/README.md)
adds stale selection during refresh and a fresh warm read at the same positions.
IPv6 upstream sockets and other Q043 schedules retain separate obligations. These functional observations
provide no load, timing, structural-coverage or compatibility-approval credit.

The [alternating-view extension](../short-source-views/README.md) now covers live and expired
shorter-source reads across static views at all 12 supported native positions.
Other Q043 schedules and independent compatibility decisions remain open.
