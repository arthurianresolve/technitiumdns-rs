# Live narrow entry after broad-scope expiry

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

Q043, case `S05-ECS-001`; main and legacy source `be3a6e07`. This closes the
stated broad-expiry route evidence gap for `S05-ECS-EXPIRED`. It does not
approve the compatibility difference or accept S05.

## Schedule and results

Each target first caches a live narrow `.24` answer with TTL 120, then an
outside source primes overlapping broader `.16` data with TTL 1. After a
measured wait of at least 1,500 ms, the first client queries twice. IPv4 uses
/24 within /16; IPv6 uses /64 within /56. The outside prime forces a peer
request, rather than accidentally reusing the first entry. Both targets have
stale serving disabled. Signatures remain valid during this RRset-TTL test.

All 12 native default, conditional and named UDP/TCP/DoT/HTTP2-DoH positions
run in both client/ECS families, with validation off/on and two repetitions.

| Observation | Pinned original | Rust |
| --- | --- | --- |
| First two answers | Narrow `.24`, then broad `.16` | Same |
| Lookup after broad expiry | New global `.99`, TTL 90, scope /0; one leaf request | Live narrow `.24`, TTL 119, original narrow scope; no peer work |
| Final warm read | Global `.99`, scope /0; no peer work | Narrow `.24`, narrow scope; no peer work |
| Validating cumulative peer counts | `[8,9,10,10]` | `[8,16,16,16]` |
| Nonvalidating cumulative peer counts | `[1,2,3,3]` | `[1,2,2,2]` |

AD follows validation. The peer supplies independently verified Ed25519
signatures only in validating profiles; both targets retain them. Original
response DO is clear when validation is off; Rust preserves client DO.
On the selected upstream, original non-UDP profiles use one connection
versus two for Rust. TLS uses
1.3, `h2` on DoH and no negotiated ALPN on DoT. Work and connection differences
remain separate from any latency, load or acceptance claim.

Original direct observations retain the live narrow and expired broad
records before lookup, then add the new global entry. The expired record
reports TTL 30 with both `expired` and `stale` true. That is retained-record
metadata, not a live TTL or served stale answer. Native publication snapshots
hold two entries and two scope indexes. After the wait, actual warm selection
keeps the narrow entry, removes the broad entry and its scope index, and
releases its exact byte charge. Counts are `[1,2,1,1]`; warm bytes equal the
first narrow reservation. No failure or active flight remains. The native
proof-eligibility `stale_allowed` bit stays true while the actual stale limit
is zero; the raw auditor checks the configuration as well as the snapshots.

## Controls and provenance

[Inputs](inputs.json) · [Original parent comparison](parent-comparison.json) ·
[Field comparison](comparison.json) ·
[Collector](../../../tools/reference/capture_broad_expiry_routes.py) ·
[Verifier](../../../tools/reference/verify_broad_expiry_routes.py) ·
[Raw auditor](../../../tools/reference/audit_broad_expiry_routes.py)

There are **290 target processes**, 1,158 workload replies, 290 local-authority
controls and 192 native competing-route controls. Direct state includes 488
original observations and 480 native observer snapshots: 384 workload
snapshots plus 96 route-control snapshots. Stock and observer typed results
and peer work agree; client TTL differences between those roles are at most
one second. Stored entry TTL fields describe original lifetimes; client
TTLs and original direct-record remaining TTLs are checked separately.

The 96 paired profiles contain 384 replies. Differences occur in 192 each
of address, ECS, DO and TTL fields, and 240 cumulative peer-count fields.
Original main trials make 624 peer exchanges versus 864 for each native role.
The two legacy controls add six original exchanges.

Before native replay, two original controls repeated the frozen
[three-query parent](../resolver-ecs-overlap-expiry-reference.json) with its
five-second narrow TTL. All six client requests and responses match byte for
byte. The raw auditor also matches six ordered peer exchanges after checking
correlation and normalizing only transaction IDs. Before-lookup metadata
matches the parent's expired broad TTL 30 and live narrow bound of 2–4
seconds. Cache enumeration order is ignored while multiplicity is preserved.
The main extension increases narrow TTL to 120 and adds the final warm read.
The adapter relocates disposable listener/peer ports; the actual peer port
is 8854 and is checked in each target configuration.

The original remains DnsServer `9c16176002f17d88a255180d2668169411dc39e7`
with TechnitiumLibrary `e977ca5c56e0eda080b17fcd6eb4291c108be7db`, .NET SDK
10.0.405/runtime 10.0.16. All four loaded assemblies, including BouncyCastle,
are checked against the frozen validation baseline; the three assemblies
recorded by the older parent also match. Default original routes use the
default forwarder; conditional and named counterparts use its forwarder-zone
primitive. Native named routes prove precedence over live default and rule
controls. No Advanced Forwarding app is used.

Native stock/observer binaries reuse separate locked Rust 1.99.1 fixture-root
builds with complete runtime objects unchanged from `68700e9`. Reports bind
source, binary, lockfile, toolchain, namespace and observer identities. Each
process uses independent synthetic trust material in a fresh loopback-only
network namespace on VM108. Upstream sockets are IPv4; client sockets and
explicit ECS use their declared family.

All 290 raw trials passed independent fixture-chain and returned-signature
verification, full peer/client RRset checks, actual prefix work counts,
monotonic wait/order checks, trust XML, loaded identities, compiled original
source and actual configuration auditing. Eight mutation tests reject
changed parent bytes, expired records presented as live, missing or short
waits, substituted answers/scopes, lingering expired charges/indexes,
proof/work substitutions and source/profile/route-control drift. Raw packets,
keys, certificates and generated configuration remain outside Git.

```sh
python3 -B tools/reference/verify_broad_expiry_routes.py
python3 -B -m unittest discover -s tools/reference -p test_broad_expiry_routes.py
python3 -B tools/reference/verify_evidence.py
# Development environment with retained private sidecars and capture libraries:
python -B tools/reference/audit_broad_expiry_routes.py LOCAL_RAW_ROOT
```

The full offline verifier at `42b1b07b` passed all 756 tests after merging
remote S03 evidence. That merge left daemon, probe and capture inputs
unchanged.

This matrix covers broad expiry in one view with stale service disabled.
Other stale policies, configuration changes across views, IPv6 upstream
combinations, remaining Q043 schedules, load, structural coverage and
independent review remain open.
