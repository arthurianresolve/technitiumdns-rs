# Source-zero ECS route chronology

The current-source refresh at [`58463a79`](../source-zero-routes-58463a79/README.md)
preserves this group and reruns the same 12-position matrix with Python 3.13.5
captures. This directory remains the earlier digest-pinned history.

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
192 stock and observer processes.
Across 384 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../ECS-ROUTE-REPLAY-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The following sections describe the original capture.

Case `S05-ECS-001`, Q043. The matrix closes the stated source-zero peer
and warm-echo route gaps; compatibility decisions remain pending. It covers
all 12 native default, conditional and named UDP/TCP/DoT/HTTP2-DoH positions,
both client/ECS families, validation off/on and two repetitions.

## Observed behavior

Each fresh target receives four UDP client queries: source-zero prime,
ordinary-prefix prime, source-zero warm and ordinary-prefix warm. The peer
supplies `.10` with source zero and scope /32 or /128, then `.20` with a
covering scope /0. Both records have TTL 120. Ordinary client sources are
/24 IPv4 or /56 IPv6; configured caps are /32 and /64 respectively.

| Observation | Pinned original | Rust |
| --- | --- | --- |
| First source-zero upstream query | No ECS option | Explicit family, source /0, scope /0, no address bits |
| First client reply | `.10`, source /0, scope /32 or /128 | Same |
| Ordinary prime | `.20`, requested source, scope /0 | Same |
| Warm source-zero reply | `.10`, no ECS | `.20`, source /0, scope /0 |
| Ordinary warm reply | `.20`, requested source, scope /0 | Same |
| Additional warm peer work | Zero | Zero |
| Validating cumulative peer counts | `[8,9,9,9]` | `[8,16,16,16]` |
| Nonvalidating cumulative peer counts | `[1,2,2,2]` | Same |

AD follows validation. The peer supplies independently verified Ed25519
signatures only in validating profiles; both targets retain them. With
validation disabled, original response DO is clear and Rust preserves DO.
The original receives an unsolicited ECS option on its first peer reply;
it retains `.10` as unscoped alongside the scope-/0 `.20`. Rust solicits ECS
and retains an `ExactSource(0)` object beside a `Covering` object. Both native
index networks are /0, but stored client sources, scope-use classes and
reported scopes remain distinct. Warm source-zero lookup actually selects
the covering object. Byte reservations remain stable after the second fill,
with no failures or active flights. This is measured cache selection, not an
inference from matching network strings.

All non-UDP profiles use one original connection versus two native
connections. Encrypted sessions use TLS 1.3, with `h2` on DoH and no negotiated
ALPN on DoT. Validation peer-work differences remain separate from any load,
latency or approval claim.

## Evidence and controls

[Inputs](inputs.json) · [Original parent comparison](parent-comparison.json) ·
[Field comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_source_zero_routes.py) ·
[Offline verifier](../../../tools/reference/verify_source_zero_routes.py) ·
[Raw auditor](../../../tools/reference/audit_source_zero_routes.py)

There are **290 target processes**, 1,160 workload replies and 290 local
synthetic-authority controls. Native conditional/named routes add 192 live
competing-route controls. Direct state includes 392 original observations
and 480 native observer snapshots: 384 workload snapshots and 96 route
controls. Stock and observer typed responses and work agree; independently
bounded TTLs remain 115–120 seconds. Source, entry and namespace identities
are checked separately.

The 96 paired profiles contain 384 replies. Differences are 96 addresses,
96 ECS fields, 192 DO fields and 144 cumulative peer-count fields. Original
main trials make 528 peer exchanges versus 864 for each native role. The
separate two legacy controls add four original exchanges.

Before native replay, two original controls matched all eight client
requests/replies and cache contents of the frozen
[chronology](../resolver-ecs-chronological-reference.json). Their client
query bytes are exact. The adapter relocates the disposable listener and
peer ports; it compares the declared client fields, per-step peer work,
source-zero omission, ordinary prefix and retained records. Cache enumeration
order is ignored while record multiplicity is preserved. The older parent
records three loaded assemblies; the new controls also verify BouncyCastle
against the frozen four-assembly validation baseline.

Legacy controls bind source `837eb05c`; all main captures bind `b4bfaf61`.
The original is DnsServer `9c16176002f17d88a255180d2668169411dc39e7` with
TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`, .NET SDK
10.0.405/runtime 10.0.16. Default original routes use the default forwarder;
conditional and native counterparts use the original conditional-forwarder
zone primitive. Native named routes additionally prove precedence over a
live competing rule and default target. No Advanced Forwarding app is used.

Stock and observer reuse their separate locked Rust 1.99.1 fixture-root
builds, whose complete runtime objects matched `68700e9` at capture time.
Reports bind binary, lockfile, toolchain, runtime and observer identities.
Every trial uses fresh synthetic trust material and a loopback-only network
namespace on VM108. Upstream sockets are IPv4; client sockets and explicit
ECS use the declared family. No live DNS service is involved.

The first main attempt configured a /128 IPv6 source cap and failed during
IPv6 target initialization, before listener readiness: the original supports a maximum configured /64.
The corrected cap preserves the intended /56 ordinary query and the peer's
reported /128 special scope. The failed attempt remains private. Initial
comparison checks also rejected the extra loaded BouncyCastle assembly and
cache enumeration order; the explicit assembly baseline and multiset check
resolved those observer differences without changing the observations.
The raw auditor initially assumed the older peer port; it now verifies the
actual source-bound port, 8854.

All 290 raw trials passed independent fixture-chain, returned-signature,
full peer/client RRset, event-prefix work, loaded-identity, trust XML,
actual configuration and compiled-runner-source auditing. Eight mutation
tests reject missing disclosure, address bits on /0, wrong warm selection,
collapsed cache classes, lost/duplicated original records, altered flags,
TLS/work substitutions and source/build/control drift. Raw packets, keys,
certificates and generated configuration remain outside Git.

```sh
python3 -B tools/reference/verify_source_zero_routes.py
python3 -B -m unittest discover -s tools/reference -p test_source_zero_routes.py
python3 -B tools/reference/verify_evidence.py
# Development environment with retained private sidecars and capture libraries:
python -B tools/reference/audit_source_zero_routes.py LOCAL_RAW_ROOT
```

This matrix exercises live entries in one view. Source-zero cross-view
reads, additional expiry schedules, IPv6 upstream combinations, management
reconfiguration, other Q043 cases, load and MC/DC remain separate obligations.
No deviation or integrated slice acceptance is approved here.
