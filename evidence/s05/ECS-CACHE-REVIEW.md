# S05 ECS cache selection source review

`S05-ECS-001` (Q034) is open. No Rust production ECS cache exists yet. The pinned original cache, expiry control, UDP client-wire paths and direct shadow-view lookup have been captured; simultaneous genuine ECS and a private view, and integrated Rust resolution remain unobserved. This review records a source-level conflict, a Rust scope selector and a test gate; it is not S05 acceptance evidence.

The pinned `DnsServer` checkout is `9c16176002f17d88a255180d2668169411dc39e7`. In `DnsServerCore/Dns/Zones/CacheZone.cs`, `QueryRecords` first excludes cache subnets longer than the query subnet. Among remaining matching subnets, its comparison at [line 422](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/CacheZone.cs#L415-L426) replaces the selected entry when the candidate prefix length is *smaller*. Given matching /16 and /24 entries and a /24 query subnet, this source path chooses /16. It selects a subnet before it validates the RRset, so expiry or type availability can affect the final result and must be measured.

The checkout's `CacheZone.cs` Git blob is `37038c246f3991e08f3a86f7250405c72129647a`, matching the source audit. Its SHA-256 is `0a64f4bca9f213605b902bc0e35b83c623438c225bcfd1c27709e1aedd9e6423`.

[Issue #2353](https://github.com/TechnitiumSoftware/DnsServer/issues/2353) reports a /16 answer while both /16 and /24 entries were present and unexpired in v15.6.2. Its public body omits the exact query sequence and ECS fields. A maintainer response on 16 December 2026 describes the broader-scope choice as intentional for answer consistency. This explains the implementation intent but does not change the [RFC 7871 §7.3.2](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3.2) longest-prefix cache lookup rule. RFC §7.3.1 also defines when a stored prefix is eligible. The public report alone cannot prove eligibility for every entry or isolate the internal path.

## Direct original cache-path capture

The [synthetic inputs](resolver-ecs-inputs.json) pass ECS-tagged A responses through the original `CacheZoneManager.CacheResponse`, inspect the retained records, and read them through `CacheZoneManager.Query`. They test overlapping IPv4 /16 and /24 scopes in both insertion orders, a /16-only control, an address outside the /24, and overlapping IPv6 /48 and /56 scopes. The original source returned /16 in both IPv4 overlaps and /48 in the IPv6 overlap. All retained entries were present and unexpired at lookup; each returned TTL was 120. The [normalized reference](resolver-ecs-reference.json) records the exact query ECS fields, retained scopes, selected answers and independent RFC expectations. Three overlapping cases differ from the RFC longest-prefix result; the two controls agree.

Two paired captures used four independent .NET processes (`1055439`, `1055486`, `1055591`, `1055629`) in fresh network namespaces. Both normalized reports have SHA-256 `7e16f88ac6ee6782c4ed9d51a63693cc3da990670c40472a3a7d5d717688e869` after reprocessing the original raw captures with the added digest control. The comparator checked loaded assembly digests against the S00 build manifest, rejected changed answer, missing scope, changed query ECS, changed assembly digest and reused-process controls, and reproduced five cases in each process. The Rust [differential test](../../crates/tdns-engine/tests/ecs_reference.rs) applies the reviewed inputs to `select_scope` and requires exactly three explicit original/RFC differences.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference
```

This live-entry direct capture does not measure a client DNS packet or upstream peer count. The separate wire captures below supply those observations. Direct shadow-view isolation is measured separately; integrated Rust resolution remains open.

## Direct expiry control

The separate [expiry inputs](resolver-ecs-expiry-inputs.json) prime both /16 and /24 records with TTL 120, then call the original `DnsResourceRecord.ResetExpiry(0)` on exactly one stored record. The [expiry report](resolver-ecs-expiry-reference.json) records each retained scope, its `IsExpired(false)` state, and the direct cache result. With the broad /16 expired and the narrow /24 live, `CacheZoneManager.Query` returned no A answer. With the narrow /24 expired and the broad /16 live, it returned `192.0.2.16` with /16 scope and TTL 120. This confirms that the source selects a broad scope before validating its RRset and does not retry the live narrow scope when the selected broad record is expired.

Two paired captures used four independent processes (`1074297`, `1074333`, `1074566`, `1074603`). Both normalized reports have SHA-256 `6a68bbbbcf41cd00c0785e2d5c547820b0b38ca4d90d078ef3074d20f01b7d9b`. The comparator rejected changed selected data, expiry state, stored scope, assembly digest and process identity. The Rust [differential test](../../crates/tdns-engine/tests/ecs_reference.rs) requires the one original/RFC difference and the matching control. `ResetExpiry(0)` is a controlled intervention, not an observed natural TTL lapse. This direct control has no client packet or peer observer; the expiry wire capture below supplies those observations.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-expiry
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference
```

## Original UDP client-wire capture

The [wire report](resolver-ecs-wire-reference.json) uses the same pinned inputs after priming the original cache manager. The server receives each ECS query from `127.0.0.31` on an isolated loopback UDP listener at `127.0.0.1:54058`; the recorded reply peer is that listener. An independent UDP peer at `127.0.0.11:53011` is configured as the forwarder; a marker packet first proves its observer socket works. For every client query, the comparator checks exact query bytes, reply header and question, A data and TTL, the response ECS option bytes, and a 50 ms quiet window at the peer. The five replies matched the direct cache result. Both insertion orders returned `192.0.2.16` with ECS scope /16; the IPv6 overlap returned `192.0.2.48` with scope /48. The peer received zero resolver queries in all five measured windows.

Two paired captures used independent processes `1070408`, `1070534`, `1070909` and `1070997`. Their normalized reports match byte for byte with SHA-256 `2d888f1a10a88bb0455b73a5c7f41af920be343604955600b500db21722fd723`. Five negative controls were rejected: changed wire A data, changed wire ECS scope, missing positive observer control, hidden upstream request and reused process. A prior manual wire attempt failed before observation because the fixture set `ForwarderTimeout` below the original setter's 1000 ms minimum; the corrected run uses 1000 ms. The raw failure remains in ignored `.reference/resolver-ecs-wire-runs/manual/`.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-wire
python3 -B tools/reference/verify_evidence.py
```

This is a synthetic loopback client and peer, not the public issue reporter's unpublished sequence. It establishes the pinned server's result for these exact live inputs, with measured zero upstream activity. The separate expiry and shadow-view captures follow; the eventual Rust resolver path remains open.

## Original UDP expiry wire capture

The separate [expiry wire inputs](resolver-ecs-expiry-wire-inputs.json) repeat both direct expiry states with a controlled forwarder at `127.0.0.11:53011`. The [normalized wire report](resolver-ecs-expiry-wire-reference.json) records the exact client query and response bytes, stored entry expiry states, typed reply fields, and peer packets with bounded variable fields. The peer observer received a marker before each paired run. For `expired-broad-live-narrow`, the server missed the live /24 entry, sent exactly one ECS /24 query to the peer and returned the peer's `192.0.2.99` A answer with TTL 90 and ECS scope 0. For `expired-narrow-live-broad`, the server returned cached `192.0.2.16` with TTL 120 and ECS scope /16; the peer received zero queries during the measured window. The client received both replies from `127.0.0.1:54058`.

Two paired captures used four independent processes (`1078937`, `1078983`, `1079078`, `1079125`). Their normalized reports match byte for byte with SHA-256 `233db8f0f7ee4d81530c57b362a63f94952098cac380403e8fd23e494e18aa46`. The comparator checks the full client and peer packets, the synthetic peer response, the loaded assembly digests, the source endpoints and a 50 ms quiet window. The peer DNS ID and UDP source port varied across processes. The comparator validates the ID against its paired response and the port as a loopback source, then masks only those two fields in the committed report; the exact packets remain in ignored `.reference/resolver-ecs-expiry-wire-runs/` captures. Six controls were rejected: changed client A data, peer ECS, observer control, hidden peer request, peer source and reused process. An initial run exited after both captures because its comparator file was not yet present; its raw captures were preserved and later passed the completed comparator.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-expiry-wire
python3 -B tools/reference/verify_evidence.py
```

The wire capture uses immediate `ResetExpiry(0)` intervention, so natural TTL lapse and cache persistence across restart remain separate questions. It measures the original server's fallback and peer activity for these inputs; it does not prove a Rust resolver will serve the live /24 entry without forwarding.

## Original shadow-view cache control

The [shadow-view inputs](resolver-ecs-views-inputs.json) synthetically prime two distinct `/32` group markers through the original `DnsDatagram.SetShadowEDnsClientSubnetOption(..., true)` and `CacheZoneManager.CacheResponse` path. The [direct cache report](resolver-ecs-views-reference.json) records both retained, unexpired entries and five exact-key reads. View A returned `192.0.2.41`, view B returned `192.0.2.42`, and view A still returned its own value after reading B. An unprimed third view and a request without a marker both missed. Neither request nor direct cache reply exposed a public ECS option. This exercises the Advanced Forwarding app's internal shadow-marker mechanism; these markers are not genuine public ECS scopes.

Two paired captures used four independent processes (`1082557`, `1082593`, `1082704`, `1082748`). Their normalized reports match byte for byte with SHA-256 `e38a5d37887a7de6718771f02acbb2d1f2a3a00b27faba96b59ce966e6dd649d`. Six controls were rejected: cross-view answer substitution, false hit in the unprimed view, public-marker leak, missing stored view, changed loaded assembly digest and reused process. The initial paired run exited after capture because the comparator file did not yet exist; its raw observations were preserved and later passed the completed comparator.

[S05-VIEW-001/002](RESOLVER-VIEWS.md) separately capture the Advanced Forwarding app, client packets, controlled peers and warm-cache variation for two views. The direct shadow-view control here does not measure peer traffic or prove that genuine ECS and a private view coexist correctly through the app and resolver. The Rust production cache must represent the view independently of public ECS and retain both entries under concurrent first writes; the existing view captures observed possible original-server entry loss during that race.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-views
python3 -B tools/reference/verify_evidence.py
```

For `technitiumdns-rs`, keep genuine ECS separate from private `PolicyViewId`. The backend-neutral [Rust selector](../../crates/tdns-engine/src/ecs_cache.rs) now chooses the longest live covering scope among entries already isolated by query tuple and view; it consults exact-source entries only when no covering scope matches. Four unit tests cover both /16 and /24 insertion orders, expiry, an exact-source fallback and IPv6. The selector is not wired to a production resolver or cache. It does not parse ECS, admit cache entries or prove that a response scope is eligible. Those responsibilities remain in S05.

This is a deliberate standards-oriented compatibility deviation from the pinned C# selection rule, not a claim that the original server has been fixed. The original cache and wire results and RFC expectation are recorded separately. Do not change the Q025 resolver trial to treat public ECS as a view marker. S05 backend selection, Q034 and this case remain open until the joint public-ECS/private-view capture, integrated Rust candidate run and reviewer decision exist.

| Deviation field | Recorded decision for `S05-ECS-001` |
|---|---|
| Exact cases and fields | `ipv4-broad-then-narrow`, `ipv4-narrow-then-broad`, `ipv6-broad-then-narrow`: selected A address and response ECS scope. `expired-broad-live-narrow`: direct cache hit, client A address, TTL, response ECS scope and peer request count. |
| Pinned original | Live overlaps: IPv4 `192.0.2.16` with /16 scope in both orders; IPv6 `192.0.2.48` with /48 scope. Direct lookup and client wire agree, TTL 120 and no peer request. Expired broad/live narrow: direct lookup misses despite a retained live /24; one peer query yields `192.0.2.99`, TTL 90, scope 0. |
| Intended Rust result | Live overlaps: IPv4 `192.0.2.24` with /24 scope in both orders; IPv6 `192.0.2.56` with /56 scope. Expired broad/live narrow: a cache hit on `192.0.2.24` with /24 scope and no peer request, subject to eligibility, live state and the same query tuple and policy view. Integrated wire TTL is not yet measured. |
| Reason | RFC 7871 §7.3.2 selects the most specific eligible covering scope. A broader answer can be wrong for the narrower subnet even while its own cache entry remains live. |
| Review decision | Pending. The selector and its differential regression are implemented, but no integrated Rust resolver result or S05 approval exists. |
| Regression | `crates/tdns-engine/tests/ecs_reference.rs` asserts the three live-overlap differences, one expiry difference and three matching controls against frozen independent references; `ecs_cache.rs` covers expiry, exact-source fallback and IPv6. |
| Re-evaluation | Repeat reference capture if the pinned upstream, eligibility rules or RFC interpretation changes; review again after joint public-ECS/private-view observations, cache integration, or a proposed return to the original behavior. |

Verification on Rust 1.99.1: `cargo +1.99.1 test --locked --offline -p tdns-engine ecs_cache` passed four tests; `cargo +1.99.1 test --locked --offline --workspace` passed; `cargo +1.99.1 clippy --locked --offline --workspace --all-targets -- -D warnings` passed. The selector's MC/DC condition occurrences and integrated DNS replies remain unmeasured.
