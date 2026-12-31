# Native zero-cap coexistence and independent expiry

The [`0ffdc971` reports](rust-0ffdc971.json.gz) are part of the
[route and cache replay](../ROUTE-REPLAY-0FFDC971.md) before forwarding reload.
See the [checkpoint](../../material-improvements/REQUALIFICATION-CHECKPOINT.md)
for current source checks.

## Earlier captures

The [`a7330b6f` replay](rust-a7330b6f.json.gz) covers
128 stock and observer processes.
Across 704 paired replies, the verifier reproduced the
[comparison](comparison.json) with the pinned Technitium results.

The [replay summary](../SIGNED-ROUTES-A7330B6F.md) covers the shared builds.
Earlier reports at [`d91aae8d`](rust-d91aae8d.json.gz) and [`608c18b5`](rust-608c18b5.json.gz)
remain pinned. The verifier also checks the [independent repeat at `937718fd`](rust-937718fd.json.gz)
against the same original results. The shared campaign totals count only
the `a7330b6f` pair.


For `S05-ECS-001` / Q043, **128 Rust daemon processes** exercised unscoped
and covering `/0` answers together in one native view. The stock and observer
builds agreed on all 1,408 signed replies and their peer work. Every daemon
also answered a local authoritative control. All 704 observer snapshots
reconciled cache entries, scope indexing, bytes and released flights.

The matching pinned-original capture adds 64 fresh processes, 704 resolver
replies and 64 local-authority controls on the same frozen profiles. It
confirms both entries coexist and expire independently, while exposing
different answers for explicit source zero. The earlier
[single-answer paired capture](../RESOLVER-SIGNED-ECS-ZERO-CAP-5747C30.md)
remains separate evidence. Independent compatibility review and S05/S06
acceptance remain open.

## Frozen workload and coverage

The [inputs](inputs.json) were committed before capture. Each executable ran
the following 64 profiles, each in a fresh loopback-only network namespace:

| Dimension | Values |
| --- | --- |
| Encrypted upstream | DoT; HTTP/2 DoH, both on IPv6 sockets |
| Explicit client ECS family | IPv4; IPv6 |
| Validation | Disabled; enabled |
| First published answer | Unscoped; covering `/0` |
| First expired answer | Unscoped; covering `/0` |
| Independent repetition | A; B |

The client uses synthetic `127.0.0.31`, which does not infer public ECS.
A client query without ECS therefore primes an unscoped answer. The other
query carries an explicit full source, capped to `/0` upstream. Both leaf
requests remain pending before either reply is released, proving separate
flights and permitting both entries to coexist in either publication order.

The unscoped answer is `192.0.2.10`; the covering answer is `192.0.2.20`.
The selected short-lived answer has TTL 2 and its sibling TTL 60. A separate
DNSKEY warm-up makes trust-chain work visible before the two A requests.
Every served RRset and RRSIG is checked independently with the generated
Ed25519 chain, including when Rust validation is disabled. AD follows the
configured validation mode. The local authority control bypasses recursion.

## Observed lifecycle

Each process checks 11 signed replies:

1. Warm the trust chain with a DNSKEY query.
2. Publish the two held A replies in the selected order.
3. Read unscoped, explicit full-source and explicit source-zero clients warm.
4. Wait beyond the short TTL, then read the surviving entry without peer work.
5. Refetch the expired entry and publish its new answer, `.11` or `.21`.
6. Repeat all three warm reads without further peer work.

Rust selects the unscoped answer for the client without ECS and the covering
answer for both explicit ECS forms. Explicit source zero does not select
the distinct unscoped entry. Client ECS echoes preserve the current caller's
source and scope zero. The peer sees a four-byte ECS body containing only
family and zero prefix lengths, with no client address bytes. Trust-chain
queries carry no ECS. Validating requests additionally carry the observed
DNSSEC-algorithm-understood option.

The scoped expired entry is reclaimed before the survivor's read. An expired
unscoped entry can remain reserved until its own lookup; it is marked neither
fresh nor eligible and is never selected. Refresh replaces the expired entry
without invalidating the live sibling. After refresh, all retained lifetimes
are 60 seconds. No failure entry or flight remains at the warm checkpoints.

| Validation | Total peer queries per process | Leaf A queries | Warm peer queries | Refresh work |
| --- | ---: | ---: | ---: | --- |
| Disabled | 4 | 3 | 0 | One A query |
| Enabled | 19 | 3 | 0 | A plus leaf DNSKEY |

The enabled totals include the initial trust warm-up and both cold
partitions. Refresh reuses the enclosing chain for either expired partition;
it does not repeat the parent DS and DNSKEY work. This is measured existing
cache behavior, not a performance improvement claim or an implementation
change in this pass.

## Matching pinned original

[Original record](original.json) · [Field-level comparison](comparison.json)

The project-owned runner uses the pinned original assemblies with a default
encrypted forwarder, source cap `/0`, the requested validation setting,
minimum TTL zero, no stale service and the same local authority control.
Only a disposable copy of the runner receives those settings; the shared
runner and original server binaries remain unchanged. Both publication
orders and expiry orders run twice for both families and transports.

| Field | Pinned original | Rust |
| --- | --- | --- |
| Client without ECS | Unscoped `.10`, then `.11` when that entry is refreshed | Same |
| Full-source client | Covering `.20`, then `.21` when that entry is refreshed | Same |
| Explicit source-zero client with both entries live | Unscoped `.10`, or `.11` after its refresh; no response ECS | Covering `.20`, or `.21` after its refresh; ECS source/scope zero |
| Cold or refreshed covering reply | ECS source/scope zero | Current caller's source and scope zero |
| Warm full-source reply | Current caller's source and scope zero | Same |
| Validation disabled, client DO set | Response DO clear; no RRSIG | Response DO set; supplied RRSIG retained |
| Validation enabled | AD and DO set, independently checked RRSIG | Same |

The 704 paired replies have matching IDs, phases, types and AD. There are
128 answer differences, 224 ECS differences, and 352 each for DO and RRSIG
visibility. The TTLs of matching answers agree exactly in this capture.
Source-zero clients select different records: their TTLs differ by 58
seconds before expiry and 2 seconds after refresh. Those are reported
alongside the different answers, without applying a same-answer age mask.

All ordinary warm reads add zero peer work. Total original peer requests
per process are 4 without validation and 11 with it, compared with Rust's
4 and 19. With validation enabled, the original validates the enclosing
chain during warm-up, then needs only an A query on refresh. Rust repeats
the leaf DNSKEY lookup. Across 64 profiles, this is 480 original and 736
Rust requests; the 256 additional Rust requests occur in validated profiles.
The existing Rust chain reuse and its additional request work remain
separate from any latency, throughput or approval claim.

Original direct snapshots retain both A records until refresh, including
the expired one. That expired record reports TTL 30 **and `expired=true`**;
this is not a measured live TTL or a stale client reply. The fresh lookup
refetches it and preserves the live sibling. The Rust observer separately
shows early reclamation of an expired covering entry and ineligibility of
an expired unscoped entry.

The configured upstream source is `2001:db8::22`. Rust uses it. The original
uses `::1` for the loopback peer, consistent with the pinned
[TCP source-selection branch](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ClientConnection/TcpClientConnection.cs#L174)
and [HTTP branch](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/ClientConnection/HttpsClientConnection.cs#L144),
which deliberately bypass configured binding for loopback. Peer answers do
not depend on source address. This is a measured source-policy difference,
not evidence of IPv6 source parity on a deployment network.

The first observer expected the configured source and rejected the peer.
Its failing worker log is retained locally, but its exact rejected peer
tuple was not preserved. The replacement captures retain the actual source
and raw exchanges and pass all 64 profiles. That failed observer attempt
receives no compatibility credit.

## Build and evidence identity

### Current-source requalification at `b4c6ad91`

The [primary pair](rust-b4c6ad91.json.gz) and its
[independent repeat](rust-b4c6ad91-repeat.json.gz) each cover 128 stock and
observer daemon processes. Their process sets are disjoint, and both pairs
match the pinned-original comparison across all 64 profiles. Each pair
contains 1,408 signed client replies, 128 local-authority controls and 704
observer cache snapshots. The stock binary is
`d8930b932fdbf006c293820c928368fe38fec84dc931867c53479176a733c705`; the
observer binary is
`a272e7c4bb274a904aff461d3bddb4120277ea9eb7ecba2174ba0024906d899d`.
The captures bind source `b4c6ad91`, the qualified `b941cd4b` runtime build,
both pinned Python requirement manifests and all five observed package
versions. The explicit source-zero behavior and excess validating refresh
work remain differences from the pinned original and remain open for
independent review.

### Earlier source-bound replay at `937718fd`

The refreshed [stock and observer reports](rust-937718fd.json.gz) contain all
64 profiles for each executable. Their 1,408 signed client replies and peer
traces agree; 128 local-authority controls passed. All 704 observer snapshots
reconcile cache entries, scope indexing, bytes and released flights. The stock
daemon hash is `63e513d51dec4390fac5fefabe412cdc71507c914c2b849959a706c4cacff889`;
the observer hash is `83f2f4d5166ac3a316fdca32407384efb51bd40fef62a2b6fa14f53225042ed9`.
Both builds use Rust 1.99.1 and the runtime source tree equals the
`937718fd` production runtime. The observer retains the same single-file
cache instrumentation overlay. The original source-zero compatibility
difference and excess validating refresh work described above remain open
for independent review; this replay does not grant S05 acceptance.

### Qualified binaries

The locked offline Rust 1.99.1 builds used `tdns-resolver/fixture-roots`,
the development profile and `CARGO_PROFILE_DEV_DEBUG=0`. Separate Cargo
targets produced the stock daemon `d8930b93…` and observer `a272e7c4…`.
Only the observer applied the cache overlay. The reports retain compiler,
lockfile, build-log and executable digests, arguments and runtime objects.
Earlier schema 1 reports remain historical archive evidence.

New captures use schema 2 and the pinned [DoH reuse reference requirements](../../../tools/reference/requirements-doh-reuse.txt):
dnspython 2.9.2, cryptography 51.0.1, h2 4.3.0, hpack 4.2.0 and hyperframe
6.2.1. Each report binds both requirement manifests (including the referenced
verification manifest), the five observed package versions, collector and
fixture source, each process, its synthetic anchor and network isolation.
Existing schema 1 captures remain historical archive evidence and are not
backfilled with dependency provenance. Raw daemon logs, generated keys,
certificates and configuration remain outside Git. The offline verifier checks
the frozen input and both report sets.

The first offline check assumed the captured OPT contained only ECS. It
rejected the valid algorithm-understood option on validating requests. The
checker now parses the actual option sequence and checks both options. No
packet, original observation or Rust behavior was changed to satisfy it.

## Reproduction and limits

[Collector](../../../tools/reference/replay_zero_coexistence.py) ·
[Verifier](../../../tools/reference/verify_zero_coexistence.py) ·
[Rejection controls](../../../tools/reference/test_zero_coexistence.py)

Use the collector's `capture` command with the qualified executable,
`--role stock` or `--role observer`, an immutable `--build-info` record and a
fresh `--output` directory. The observer also requires its disposable checkout
through `--observer-source`. Install the optional profile with
`python3 -m pip install --only-binary=:all: -r tools/reference/requirements-doh-reuse.txt`.
The collector requires committed source and requirement files, resolves all
paths before launching workers, then runs every profile in its own namespace.
These Python packages stay in reference tooling and outside required CI.

Run the dependency-free offline checks from the repository root:

```sh
python3 -B tools/reference/verify_zero_coexistence.py
python3 -B -m unittest discover -s tools/reference -p test_zero_coexistence.py
```

Twenty-two rejection controls cover missing profiles, reused processes or
namespaces, missing authority controls, wrong binaries, altered answers,
ECS disclosure, AD, signatures, peer work, wrong cache partitions, expired
selection and accounting. The full evidence verifier includes these checks.

The matching [original collector](../../../tools/reference/capture_original_zero_coexistence.py)
uses .NET SDK 10.0.405 and verifies all four actually loaded reference
assemblies. It binds the disposable runner overlay, binary, source,
synthetic anchor and raw-capture digests. Source and runner identity are
checked again after all profiles. The [original verifier](../../../tools/reference/verify_original_zero_coexistence.py)
checks 16 rejection controls and the separate Rust differences:

```sh
python3 -B tools/reference/verify_original_zero_coexistence.py
python3 -B -m unittest discover -s tools/reference -p test_original_zero_coexistence.py
```

The optional `--raw-root "$capture_directory"` additionally checks every
retained original client exchange, peer correlation, cache snapshot and
loaded-assembly observation and exact compiled source copy against the
normalized report. That audit
passed for all 64 processes. Raw packets, generated keys, certificates,
logs and configuration remain outside Git. Only normalized observations
and their digest pins are published.

Future captures materialize the runner from its committed files, excluding
untracked source files. The retained source copy for this capture also
passed the byte-for-byte manifest and overlay audit.

This matrix covers one default native view and one upstream address family.
It does not cover additional route positions, cross-view reuse, signed scoped
denials, heap usage, load or MC/DC. The original nonvalidating default
forwarder clears response DO; the [conditional encrypted fixtures](../do-signature/README.md)
preserve it. Keep those observations separate.
The explicit-peer source-zero/exact-entry rule under `S05-ECS-ZERO-COLLISION`
is a different cache path and receives no credit from this native replay.
