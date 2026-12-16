# S05 ECS cache selection source review

`S05-ECS-001` (Q034) is open. No Rust production ECS cache exists yet. The pinned original cache path has been captured, while the original client-wire and policy-view paths remain unobserved. This review records a source-level conflict, a Rust scope selector and a test gate; it is not S05 acceptance evidence.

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

This capture exercises the original cache manager directly. It does not measure a client DNS packet, upstream peer count, policy-view partition, response expiry or an integrated Rust resolver. Those observations are still required by Q034. The absence of peer instrumentation here is missing evidence, not a measured zero.

For `technitiumdns-rs`, keep genuine ECS separate from private `PolicyViewId`. The backend-neutral [Rust selector](../../crates/tdns-engine/src/ecs_cache.rs) now chooses the longest live covering scope among entries already isolated by query tuple and view; it consults exact-source entries only when no covering scope matches. Four unit tests cover both /16 and /24 insertion orders, expiry, an exact-source fallback and IPv6. The selector is not wired to a production resolver or cache. It does not parse ECS, admit cache entries or prove that a response scope is eligible. Those responsibilities remain in S05.

This is a deliberate standards-oriented compatibility deviation from the pinned C# selection rule, not a claim that the original server has been fixed. The direct original cache result and RFC expectation are recorded separately. Do not change the Q025 resolver trial to treat public ECS as a view marker. S05 backend selection, Q034 and this case remain open until the client-wire and view captures, integrated Rust candidate run and reviewer decision exist.

Verification on Rust 1.99.1: `cargo +1.99.1 test --locked --offline -p tdns-engine ecs_cache` passed four tests; `cargo +1.99.1 test --locked --offline --workspace` passed; `cargo +1.99.1 clippy --locked --offline --workspace --all-targets -- -D warnings` passed. The selector's MC/DC condition occurrences and integrated DNS replies remain unmeasured.
