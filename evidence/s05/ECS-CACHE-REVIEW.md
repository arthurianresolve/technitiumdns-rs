# S05 ECS cache selection source review

`S05-ECS-001` (Q043) is open. Earlier local revisions called this question Q034; Q034 now retains the independently reviewed S06 zone-publication question. The renumbering changes case metadata, not the pinned ECS inputs or outcomes. The Rust `tdns-cache` positive-answer ECS boundary is used by the peer forwarder and the daemon through explicit `--upstream-udp` or `--forwarding-config` routes. The pinned original cache, expiry control, UDP client-wire paths, direct shadow-view lookup, joint public-ECS/private-view replies and exact-source admission have been captured. The [earlier integration replay](INTEGRATION-2026-12-17-Q043-MATRIX.md) passed 38 focused checks; a later daemon-only rerun passed 19 tests, including the exact frozen-client private-view replay. The complete matched daemon ECS matrix remains unobserved; the pinned Advanced Forwarding path omits public ECS upstream, so view-specific upstream ECS scopes have no matched original observation. This review records source-level conflicts, backend-neutral Rust rules and test gates; it is not S05 acceptance evidence. The exact fields also appear in the [deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).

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

This live-entry direct capture does not measure a client DNS packet or upstream peer count. The separate wire captures below supply those observations. Direct shadow-view isolation is measured separately; the live normal resolver schedules below supply matched IPv4 and IPv6 narrow-first insertion orders.

## Live overlapping-scope resolver schedule

The [frozen three-query schedule](resolver-ecs-overlap-live-inputs.json) first asks for `198.51.100.0/24` and receives `192.0.2.24` with scope `/24`. A second query for `198.51.101.0/24`, outside that narrow scope, reaches the controlled peer and receives `192.0.2.16` with scope `/16`. Both retained A entries are then live with TTL 120. The third client query returns to `198.51.100.0/24`. The [pinned resolver record](resolver-ecs-overlap-live-reference.json) shows that the original server returned the broader `/16` A answer and public ECS scope `/16`, with **zero** peer requests for the third query in a measured 50 ms window after the positive peer control. This reproduces the cache-selection issue through normal DNS client and forwarding-peer packets, without direct cache insertion.

Independent processes `1493811` and `1493858` produced the same normalized result as `1494007` and `1494054`. The comparator checks all three exact client queries and replies, the two peer query-response pairs, DNS IDs, source ports, both retained unexpired entries, loaded assembly SHA-256, peer counts and observer control. It rejected eight mutations, including a changed selected answer, changed ECS scope, expired retained entry and hidden peer request. The first paired capture exited after raw capture because its comparator had not yet been written; the raw files in `.reference/resolver-ecs-overlap-live-runs/run.u2jFlO/` later passed it and remain ignored locally.

The [matched Rust daemon regression](../../crates/tdnsd/tests/forwarding_config.rs) replays the frozen client query bytes and gives its controlled peer the same ECS sources, scopes, A answers and TTL. Rust returns the narrow `192.0.2.24` with scope `/24` for the third query and sends no third peer request. An additional Rust-only warm query outside the narrow range receives the retained broad `192.0.2.16` with scope `/16` and no peer request, proving both scopes remain usable. The [cache admission regression](../../crates/tdns-cache/src/lib.rs) inserts live broad and narrow entries in both orders for IPv4 and IPv6, then verifies the narrow hit, broad outside-range hit and public scopes. This strengthens the `S05-ECS-LONGEST` deviation in the [register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv). The pinned direct cache captures cover both insertion orders and IPv6. The concurrent broad-first resolver capture below closes the remaining normal-resolver insertion-order observation. Independent deviation review and the rest of Q043 remain open.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-overlap-live
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_chooses_live_narrow_scope_over_broad_scope
python3 -B tools/reference/verify_evidence.py
```

The [concurrent broad-first schedule](resolver-ecs-overlap-concurrent-inputs.json) sends two cold client queries before either controlled peer reply. The original resolver keys in-flight work by the question and ECS subnet. Both peer requests arrive before either is answered. The peer returns the broad `/16` A answer first and waits for that client reply before returning the narrow `/24` answer. Both live cache records are then retained at TTL 120. The [normalized reference](resolver-ecs-overlap-concurrent-reference.json) records the third `/24` client lookup returning the broad `192.0.2.16` with public scope `/16`, with zero third peer requests in the measured 50 ms window. Independent process pairs `2808297`/`2808352` and `2809285`/`2809334` agreed byte-for-byte after checking the peer DNS IDs and source ports; the normalized report SHA-256 was `cb623fc46df384a823d66040726a27309be15d049e41e20fce8afb45316aebc3` in both pairs. Eight comparator mutations were rejected, including a changed selected answer, changed scope, expired narrow entry, hidden peer request and altered loaded assembly digest. The first pair initially exited only because the comparator was not yet present; its raw observations were retained under ignored `.reference/` and passed the completed comparator.

The [matched daemon test](../../crates/tdnsd/tests/forwarding_config.rs) sends the same two frozen client packets before answering either peer query, returns the broad reply first, then the narrow reply, and verifies the final `/24` lookup returns `192.0.2.24` with public scope `/24` without another peer packet. This is a measured `S05-ECS-LONGEST` compatibility difference in both live insertion orders. It does not approve the deviation or close Q043.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-overlap-concurrent
cargo +1.99.1 test --locked -p tdnsd --test forwarding_config s05_ecs_001_daemon_keeps_concurrently_primed_narrow_scope
python3 -B tools/reference/verify_evidence.py
```

The [matched IPv6 schedule](resolver-ecs-v6-overlap-live-inputs.json) repeats this route with client ECS `2001:db8:1:100::/56`, then `2001:db8:1:200::/56` outside the narrow scope, and upstream answer scopes `/56` and `/48`. The [pinned resolver record](resolver-ecs-v6-overlap-live-reference.json) retains both A entries live at TTL 120, yet returns the broader `192.0.2.48` with public ECS scope `/48` to the third `/56` client; the peer receives zero third requests in the measured 50 ms window. Two paired captures used four independent processes (`1499950`, `1499998`, `1500122`, `1500171`) and produced identical normalized reports. The shared comparator validates all three exact client and priming peer packets, retained state, loaded assembly SHA-256, source endpoints and observer control; eight mutations were rejected. Its IPv4 report remained byte-for-byte identical after the IPv6 extension. The first IPv6 pair exited only because the comparator had not yet accepted the `/56` provenance; its preserved raw observations passed the completed comparator.

The [Rust daemon replay](../../crates/tdnsd/tests/forwarding_config.rs) uses the frozen IPv6 client query bytes and the same peer answers and ECS scopes. Its third reply contains the live narrow `192.0.2.56` with scope `/56` and no third peer request. An extra outside-narrow query receives cached `192.0.2.48` with scope `/48` without a peer request. This extends the documented `S05-ECS-LONGEST` difference to the integrated IPv6 resolver path. The broad-first IPv4 normal resolver schedules are recorded above and below; the broad-first IPv6 dual-entry schedule is recorded next. The remaining Q043 controls and independent review are still pending.

The [concurrent IPv6 broad-first input](resolver-ecs-v6-overlap-concurrent-inputs.json) sends `2001:db8:1:200::/56` and `2001:db8:1:100::/56` before either peer answer. The controlled peer returns `192.0.2.48` with scope `/48` first, then `192.0.2.56` with scope `/56`. The [pinned resolver record](resolver-ecs-v6-overlap-concurrent-reference.json) retains both live records at TTL 120, yet its third query inside the narrow range receives `192.0.2.48` with public scope `/48`. The peer receives zero third requests during the measured 50 ms window after the positive observer control. Two pairs of fresh isolated processes (`2869470`/`2869522` and `2870043`/`2870092`) produced byte-identical normalized reports, SHA-256 `f138139bf0f54fa00e206313fff4b8ddcd05a8aa894dac2d319a8f76d7927ec8`; the comparator rejected eight mutations, including a changed selected answer, changed ECS scope, hidden peer request and altered loaded assembly digest. The first pair's capture script exited at the still IPv4-specific comparator; its raw observations were retained under ignored `.reference/` and passed after the IPv6 extension. The [matched daemon test](../../crates/tdnsd/tests/forwarding_config.rs) replays the frozen client packets and peer responses, then requires Rust to select the narrow answer and scope. This is measured evidence for the `S05-ECS-LONGEST` difference in both IPv6 insertion orders; Q043 and independent review remain open.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-v6-overlap-concurrent
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_keeps_concurrently_primed_
python3 -B tools/reference/verify_evidence.py
```

An [in-process daemon route regression](../../crates/tdnsd/src/dns.rs) now replays the exact three frozen IPv4 client queries through `ConfiguredResolver`. Its controlled peer receives the two priming queries with the original ECS source fields and returns the original A answers and reported scopes. The production route cache contains one entry after the narrow reply, two after the broad reply, and two after the third client query. Rust returns the live narrow `192.0.2.24` with public scope `/24` and no third peer packet in a 50 ms window; the original retained the same two scopes but returned the broad `/16` answer. This complements the separate daemon socket replay. It does not directly inspect the cache inside that separately launched process or approve the compatibility difference. The first test build failed before behavior ran because the fixture attempted to clone the non-`Clone` `ForwardTarget`; constructing the target for each route corrected it. The focused test and strict Clippy then passed on Rust 1.99.1.

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --bin tdnsd dns::tests::s05_ecs_001_daemon_route_keeps_both_live_overlapping_scopes -- --exact
cargo +1.99.1 clippy --locked --offline -p tdnsd --bin tdnsd --tests -- -D warnings
```

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-v6-overlap-live
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_chooses_live_
python3 -B tools/reference/verify_evidence.py
```

## Natural broad-scope expiry in the live resolver

The [matched expiry schedule](resolver-ecs-overlap-expiry-inputs.json) primes a narrow `/24` A answer with TTL 5, then a broad `/16` A answer with TTL 1 from an address outside the narrow range. After 1500 ms, the third client asks inside the narrow range. The [pinned resolver record](resolver-ecs-overlap-expiry-reference.json) shows the broad record retained but expired and the narrow record still live with a raw remaining TTL of 3 seconds in all six captures. The expired record's exposed `TTL` property is 30 seconds because the original record switches to its stale-answer TTL after expiry; its `IsExpired(false)` state is true, so 30 is not live remaining TTL. The original resolver missed the live narrow entry, sent one peer request and returned the peer's `192.0.2.99` with TTL 90 and public ECS scope 0.

Three paired captures used six independent .NET processes (`1495895`, `1495942`, `1496053`, `1496106`, `1496276`, `1496421`) and produced the same normalized report. The comparator checks exact client and peer packets, retained expiry states, loaded assembly SHA-256, peer observer and source, and process independence. It bounds the live narrow TTL to 2–4 seconds after checking each raw integer and normalizes only the peer ID and ephemeral source port. Nine mutations were rejected, including a changed answer or scope, false live state, hidden peer request, bad digest and reused process. The first two paired capture scripts exited after raw capture because the comparator was still being written; their preserved raw files later passed it. The existing live-overlap schedule also remained byte-for-byte identical after the runner gained this optional wait mode.

The [Rust daemon regression](../../crates/tdnsd/tests/forwarding_config.rs) replays the exact three frozen client queries with the same peer answers, ECS scopes and TTLs. After the wait it returns the still-live narrow `192.0.2.24` with public scope `/24` and TTL 2–4, with zero peer requests in the 50 ms observation window. A further query outside the narrow range reaches the peer once and receives `192.0.2.99`, TTL 90 and scope 0, confirming the broad entry expired. This is the documented `S05-ECS-EXPIRED` improvement. The remaining Q043 matrix and independent deviation review are pending; S05 remains open.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-overlap-expiry
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_uses_live_narrow_scope_after_broad_expiry
python3 -B tools/reference/verify_evidence.py
```

The [reverse natural-expiry schedule](resolver-ecs-overlap-narrow-expiry-inputs.json) instead gives the narrow `/24` TTL 1 and the broad `/16` TTL 5. After 1500 ms the [pinned resolver record](resolver-ecs-overlap-narrow-expiry-reference.json) retains the narrow entry as expired (`IsExpired(false) = true`, exposed stale-answer TTL 30) and the broad entry as live (raw remaining TTL 3 in all four captures). The third client receives `192.0.2.16` with remaining TTL 3 and ECS scope `/16`; the peer receives zero third requests during the measured 50 ms window. Two paired captures used independent processes `1498152`, `1498200`, `1498342` and `1498388`; both normalized reports matched byte for byte. The comparator checked exact client and priming peer packets, expiry states, source endpoints, loaded assembly digests and eleven mutations. The first paired capture script exited only because the comparator was not yet present; its preserved raw observations later passed it.

The same [Rust daemon test](../../crates/tdnsd/tests/forwarding_config.rs) now replays both natural-expiry directions through one shared fixture driver. Its reverse control returns the broad `192.0.2.16`, remaining TTL 2–4 and scope `/16`, with zero third peer requests. This agrees with the pinned server and keeps the `S05-ECS-EXPIRED` difference specific to broad-expired/live-narrow selection. Q043 and S05 remain open for the other controls and independent review.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-overlap-narrow-expiry
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_uses_live_
python3 -B tools/reference/verify_evidence.py
```

## Exact-source admission and scope provenance

The [special-entry inputs](resolver-ecs-special-inputs.json) configure IPv4 maximum cacheable source `/32` and prime an upstream response with source `/24`, scope `/32`, A `192.0.2.24` and TTL 120. [RFC 7871 §7.3.1](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3.1) stores this under `/24` but permits reuse only when the client query also specifies source `/24`; [§7.3.2](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3.2) tries such an entry only after a covering entry is absent. The [normalized direct-cache reference](resolver-ecs-special-reference.json) records five cases: exact `/24`, longer `/25`, shorter `/23`, a covering `/16` alongside the special entry, and the maximum `/32` control. Both independent processes in each paired capture agreed. The pinned direct cache served the special A answer to `/25` even though the RFC rule excludes it; `/23` missed and `/16` won when present. Its exact `/24` direct reply reported ECS scope `/24`, the storage prefix, while the primed upstream response reported `/32`.

Two paired captures used four independent .NET processes (`1105667`, `1105705`, `1105793`, `1105830`). Their normalized reports match byte for byte with SHA-256 `df499a15e4af5ea0ebcc7e9825c0615d488a5d5df6385f1a83de2fe5c22cebd0`. The comparator checks the five exact query ECS fields, retained entries, TTL, loaded assembly SHA-256 and both process identities. It rejected changed selected data, removed stored scope, changed query source, changed loaded assembly digest and reused-process controls. The first paired capture exited after raw capture because the comparator file did not yet exist; that failed run remains ignored in `.reference/resolver-ecs-special-runs/` and later passed the completed comparator. This direct path does not measure a DNS client packet or peer activity. The configured maximum is recorded in provenance, but `CacheZoneManager` direct calls do not establish that the normal resolver path consulted this setting; the UDP server result below supplies client and peer observations.

The backend-neutral [Rust admission rule](../../crates/tdns-cache/src/ecs_cache.rs) rejects out-of-family prefixes, stores the correct network prefix and marks source `/24`, scope `/32` as exact-source-only when the maximum is `/32`. It retains the upstream reported scope separately from the storage prefix. [The differential regression](../../crates/tdns-engine/tests/ecs_reference.rs) applies the frozen inputs and checks the one selection difference and one reported-scope difference. The [bounded cache](../../crates/tdns-cache/src/lib.rs) uses this rule and retains `/32` on an eligible cached `/24` hit; the original client-wire result and the partial Rust daemon replay are recorded below.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-special
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference
```

## Client address covered by public ECS

The candidate previously used the masked ECS address for every cache lookup.
For an ECS prefix that contains the incoming client address, [RFC 7871
§7.3.2](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3.2) instead
selects using the client address. In a controlled `S05-ECS-001` resolver test,
a `/25` reply was cached for `127.0.0.0/25`. A second client at
`127.0.0.200` sent ECS `127.0.0.0/24`. The pre-fix test exited 101: Rust
returned the lower-half `/25` A (`192.0.2.25`) without reaching the peer,
where the expected upper-half cold result was `192.0.2.24`. Earlier attempts
failed on a noncanonical ECS fixture and a duplicate ECS option in the
synthetic peer response; they supplied no product-behavior observation.

The corrected resolver compares the socket or trusted-proxy client address
when the ECS network covers it, for fresh lookup, stale lookup and failed
refresh selection. An ECS prefix unrelated to the client's address continues
to use the explicit ECS address under the current forwarding policy. The
corrected test passed: two cold peer requests produced distinct `/25` and
`/24` entries, the upper-half client received the `/24` answer, the
lower-half client still selected the `/25`, and an off-prefix ECS control
retained the explicit-address behavior. The full resolver ECS suite passed
11 tests and the daemon ECS suite passed 21. Locked offline workspace suites
passed 469 default and 474 DNSCrypt-enabled tests, zero failures and 11
ignored in each; strict workspace Clippy, formatting, the 212-test evidence
verifier and the 287-pair pinned-upstream API checker passed. This is
candidate-only RFC evidence at that stage. The
[local integrated rerun](INTEGRATION-2026-12-18-2ECE5A8.md) passed the
focused ECS groups and wider S05/S06 controls on `2ece5a8`.

### Pinned original with a covered socket client

The later [frozen input](resolver-ecs-covering-client-inputs.json) binds
separate clients at `198.51.100.8` and `198.51.100.200` inside fresh,
unprivileged network namespaces. Both addresses are documentation-range test
addresses configured only on isolated loopback. The first client inserts a
`198.51.100.0/25` answer (`192.0.2.25`). The upper-half client then sends
`198.51.100.0/24`; its ECS prefix covers its actual socket source while the
live `/25` does not. A final lower-half client sends the same `/24` query.
The peer observer is active before each schedule, and the runner records each
actual client source endpoint and a 50 ms quiet window.

The [normalized original report](resolver-ecs-covering-client-reference.json)
records peer counts `[1, 1, 0]`. The upper-half client **missed** the live
`/25`, reached the peer and received `192.0.2.24` with public scope `/24`.
Both `/25` and `/24` entries remained live. The lower-half client then
received the broader `/24` answer with no peer query, whereas the Rust
longest-scope test selects `/25` for that client. This latter difference is
already tracked by `S05-ECS-LONGEST`; the upper-half miss matches the corrected
Rust selection. The original upper-half result was not inferred from Rust.

The exploratory loopback-source run stopped when the original omitted ECS on
its forwarded query. Its raw output remains ignored under `.reference/` and
is not a cache-selection observation. The first documentation-address pair
captured processes `3229242` and `3229293`; a second independent pair after
the comparator was written captured `3229495` and `3229547`. Both normalized
reports have SHA-256
`35abb9cd4416f9f0d1bb9b3187a2a40538cc8edaa17b4fcb5cad14b6ef11579c`.
The comparator checks exact query and reply packets, both retained entries,
socket sources, peer counts, observer control, culture and loaded assemblies;
it rejects nine mutations. Only the normalized synthetic report is committed.
The Rust resolver regression now uses the same client and ECS addresses and
name. A [separate daemon UDP test](../../crates/tdnsd/tests/forwarding_config.rs)
binds actual loopback sources `127.0.0.8` and `127.0.0.200` and sends a
`/25` prime followed by lower-half, upper-half and lower-half `/24` ECS
queries through the production listener. Its upper-half
read missed `/25` and reached the peer; its lower-half read selected the live
`/25` without peer work. This is a structural socket-path replay, with
different address bytes from the pinned documentation-range capture. Exact
daemon packet pairing and independent review remain open. Q043 stays open for
the broader source, view, family and expiry matrix. The locked offline
`forwarding_config` binary passed all 48 tests, and workspace strict Clippy
and formatting passed on Rust 1.99.1.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-covering-client
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding s05_ecs_001_covering_client_uses_ingress_address_for_cache_selection -- --exact
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_uses_covered_socket_client_for_cache_selection -- --exact
```

### Shorter-source query with only a live narrow entry

The three-step capture above cannot establish why the original later selected
the broad `/24`: both entries existed by then. The [separate two-step
input](resolver-ecs-covering-lower-inputs.json) primes only a live
`198.51.100.0/25` A at TTL 120, then sends `/24` ECS from the same bound
`198.51.100.8` client. The client address lies inside the retained `/25`.
The [pinned result](resolver-ecs-covering-lower-reference.json) records a
second peer request with `/24` ECS. The original returned the peer's fallback
`192.0.2.99`, scope 0; it did not reuse the live `/25` answer
`192.0.2.25`. The peer observer was active before the queries and quiet for
50 ms afterward. This is a measured source-shorter-than-scope difference,
separate from broad-over-narrow priority.

The first pair used processes `3232631` and `3232680`; the confirming pair
used `3232932` and `3232982`. Both normalized reports have SHA-256
`0b35ee5598316bb89bea8232d705aef74a7e261e63949ea706133a549260bf77`.
The comparator checks exact client and peer packets, the sole live entry,
both socket endpoints, loaded assembly SHA-256 and nine negative controls.
The first pair's capture wrapper exited only because the comparator was not
yet written; its raw observation remains ignored and later passed the
completed comparator. Only the normalized synthetic report is committed.

[RFC 7871 §7.3.2](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3.2)
specifies that when the ECS prefix covers the client address, the initial
lookup uses that client address and ignores the query source prefix. The
stored `/25` is an ordinary covering scope with source and scope both `/25`,
so the special exact-source fallback in §7.3.1 does not apply. The corrected
Rust resolver and the actual daemon UDP test both return the cached `/25`
answer for the lower-half `/24` query with no second peer request. The
explicit `S05-ECS-COVERING-SHORT-SOURCE` deviation is pending independent
review; Q043 and S05 remain open.

The paired [Rust resolver regression](../../crates/tdns-resolver/tests/ecs_forwarding.rs)
also exercises this selection with IPv6 client addresses. It primes a live
`2001:db8:1:100::/64` scope, then sends a `/56` query from
`2001:db8:1:100::8`; the cached narrow answer is reused without a second peer
request. A `/56` query from `2001:db8:1:180::8` reaches the peer and adds the
broad scope. The narrow client still receives the `/64` answer, while an
off-prefix client continues to select by the explicit ECS address under the
configured forwarding policy. The focused Rust test passed on 1.99.1. This
uses the original server's configured `/64` IPv6 source maximum. It is
resolver-level candidate evidence; this test does not send an IPv6 packet
through the daemon listener. Neither Q043 nor the IPv6 compatibility decision
is closed.

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding s05_ecs_001_ipv6_covering_client_uses_ingress_address_for_cache_selection -- --exact
```

The subsequent [pinned IPv6 input](resolver-ecs-v6-covering-client-inputs.json)
binds actual client UDP sockets at `2001:db8:1:100::8` and
`2001:db8:1:180::8` in separate fresh network namespaces. The first client
primes a `/64` answer at TTL 120. The upper-range client then asks with a
covering `/56`, followed by the lower-range client with the same `/56`.
The [normalized original report](resolver-ecs-v6-covering-client-reference.json)
records peer counts `[1, 1, 0]`: the upper client misses `/64` and receives
the peer's `192.0.2.24` with scope `/56`; the final lower client also receives
that broad answer without peer work even though `/64` remains live. The
Rust resolver instead selects the narrow `/64` for the final client. This
extends the measured `S05-ECS-LONGEST` difference to a covered IPv6 socket
client. The separate lower-only capture below isolates the shorter-source
case without a broad cache entry.

Two independent original-process pairs (`3244464`/`3244515` and
`3245714`/`3245790`) produced identical normalized SHA-256
`3f2476da45018dd2f6cdfd21121b6e605fc81447bdffae7150b1701c57ff17f5`.
The comparator checks exact DNS packets, socket sources, both live retained
entries, peer counts, observer control, culture and loaded assembly digests;
all nine mutations were rejected. A preliminary run failed before DNS traffic
because the pinned server disallows an IPv6 ECS maximum above `/64`; a second
run failed at client bind because its namespace still assigned the earlier
test addresses. Both failed raw runs remain ignored under `.reference/`.
The successful captures use the pinned `/64` maximum. Independent deviation
review and the remaining Q043 matrix are open.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-v6-covering-client
python3 -B tools/reference/verify_evidence.py
```

The [lower-only IPv6 input](resolver-ecs-v6-covering-lower-inputs.json) primes
only a live `2001:db8:1:100::/64` A, then asks from the same bound
`2001:db8:1:100::8` socket with `/56` ECS. The [pinned result](resolver-ecs-v6-covering-lower-reference.json)
shows a second `/56` peer request and fallback `192.0.2.99`, scope zero,
while the `/64` entry remains live. This is the IPv6 counterpart of the
measured `S05-ECS-COVERING-SHORT-SOURCE` difference. The Rust resolver test
reuses `/64` for this lower client without peer work, as RFC 7871 §7.3.2
directs. The matched daemon-listener replay below checks the same selection.

Two independent original-process pairs (`3250512`/`3250564` and
`3251339`/`3251393`) produced the same normalized SHA-256
`f14b44aaf55c6a82c60d570673561a8d5154df17fd37c0eb2fc5f41c3fc84433`.
The comparator checks exact client and peer packets, the sole live cache
entry, actual IPv6 socket source, peer observer, culture and loaded assembly
digests; nine mutations were rejected. The first pair's capture wrapper
exited only because the comparator had not yet been extended for IPv6; its
raw observations remain ignored under `.reference/` and passed the completed
comparator. Independent review, the stale-path comparison and the rest of
Q043 remain open.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-v6-covering-lower
python3 -B tools/reference/verify_evidence.py
```

### Matched Rust IPv6 daemon UDP replay

The [daemon replay](../../tools/reference/replay_ecs_v6_covering.py) sends the
exact frozen client query bytes from both IPv6 captures through the
production UDP listener on `::1`. Its clients bind the same documentation
addresses in fresh isolated network namespaces. An empty synthetic blocking
policy admits only `2001:db8:1:100::/56` for recursion; it has no blocking
rules. Without that admission policy, the daemon's simple upstream mode
refuses non-loopback clients before forwarding, as an initial exploratory
run confirmed. The controlled peer listens on isolated IPv4 loopback, and
the replay checks each outgoing query against the pinned peer packet after
normalizing only its DNS ID. It sends the pinned peer reply with the live ID,
then checks the daemon's answer, TTL, public ECS source and scope, and a
50 ms quiet peer window after every client response.

The [machine-readable Rust result](resolver-ecs-v6-daemon-replay.json) shows
peer counts `[1, 1, 0]` for the three-step schedule. Rust returns the narrow
`192.0.2.25`, scope `/64`, to the final lower client; the pinned server
returned broad `192.0.2.24`, scope `/56`, with the same peer count. In the
separate lower-only schedule, Rust's counts are `[1, 0]` and its final reply
is cached `192.0.2.25`, scope `/64`; the original's `[1, 1]` schedule
returned peer fallback `192.0.2.99`, scope zero. Both Rust schedules used
the original `/64` source maximum. The daemon process does not expose its
cache occupancy, so these reply and peer observations establish selection
and work, not an internal entry count.

Two independent local namespace runs against `3238155` produced identical
JSON SHA-256 `240468043ea7db38f9d4190610ac5ee9a9a16ba68b2a40648e8e864f251de308`.
The daemon binary SHA-256 was
`43d9d9e49b46f2a5976dbcbce7e8405eb7dfaf273b761409a215d25eecdf0796`,
the same production binary as the earlier integrated rerun. The reviewed
report's SHA-256 is
`7014d022fafa517a14af8853665c6432a944738e1881aba8a633458908c9e583`;
its input and original-report digests are validated offline. The Verify
workflow now repeats this replay twice in fresh namespaces on each candidate
revision. Independent deviation review and the remaining Q043 matrix are
still required. The pinned stale-path observation follows below.

```sh
cargo +1.99.1 build --locked --offline -p tdnsd
for pass in 1 2; do
  timeout 30 unshare --user --map-root-user --net -- sh -ec '
    ip link set lo up
    ip -6 address add 2001:db8:1:100::8/128 dev lo
    ip -6 address add 2001:db8:1:180::8/128 dev lo
    exec python3 -Bu tools/reference/replay_ecs_v6_covering.py target/debug/tdnsd
  '
done
python3 -B tools/reference/verify_evidence.py
```

### Expired IPv6 scope outside the socket client's range

The [frozen stale input](resolver-ecs-v6-stale-covering-inputs.json) primes a
`2001:db8:1:100::/64` A answer at TTL 1 from a lower client. After 1,500 ms,
an upper client at `2001:db8:1:180::8` asks with a covering `/56` ECS prefix.
The controlled peer holds its fallback `192.0.2.99` reply for 850 ms, beyond
the pinned server's 100 ms and Rust's 600 ms stale wait limits. This tests
whether the expired lower scope can be served to a client it does not cover.
All addresses and peers exist only in fresh isolated namespaces.

The [original report](resolver-ecs-v6-stale-covering-reference.json) records
the expired `/64` as retained and stale before the upper lookup. The upper
client received no reply before peer release, then received `192.0.2.99`,
TTL 90, source `/56`, scope zero. The peer received one query for each client.
Two independent original-process pairs using the final runner
(`3283743`/`3283793` and `3283935`/`3283984`) yielded identical normalized reports, SHA-256
`45e3ccf26eb5afdf66797930a71c5c348a3beb3ffbadc4a242ba5ad279e2fdd3`.
The [comparator](../../tools/reference/compare_resolver_ecs_v6_stale_covering.py)
checks exact client and peer packets, actual socket source, stale cache state,
held-peer ordering and loaded assembly identities; it rejected ten controls
in each pair. The initial 300 ms exploratory capture is retained only under
ignored `.reference/`; its peer delay was shorter than Rust's stale wait and
cannot establish the matched timing result.

The [matched Rust daemon replay](resolver-ecs-v6-stale-covering-daemon.json)
used the original client and peer packets through the production UDP listener.
Two independent namespace processes returned the same fresh fallback only
after peer release, with one peer request per step and no early stale reply;
their JSON SHA-256 was
`703730886a36000e02333bed1e599c4e1ff11e9cf67224ce077b1f444b9e5b8b`.
The daemon process does not expose cache occupancy. Its reply, timing and peer
observations establish socket-level stale isolation, not an internal entry
count. The Verify workflow repeats the replay twice. Independent review and
the remaining Q043 views and exact-source matrix remain open.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-v6-stale-covering
cargo +1.99.1 build --locked --offline -p tdnsd
for pass in 1 2; do
  timeout 30 unshare --user --map-root-user --net -- sh -ec '
    ip link set lo up
    ip -6 address add 2001:db8:1:100::8/128 dev lo
    ip -6 address add 2001:db8:1:180::8/128 dev lo
    exec python3 -Bu tools/reference/replay_ecs_v6_stale_covering.py target/debug/tdnsd
  '
done
python3 -B tools/reference/verify_evidence.py
```

A separate [Rust stale-path regression](../../crates/tdns-resolver/tests/stale_forwarding.rs)
primes a `/25` A at TTL 1 from the lower-half client, waits for expiry and
holds the next peer response beyond the configured stale wait. The upper-half
client's `/24` query remains pending instead of receiving the lower-half stale
A; after the controlled peer answers, it receives the fresh `/24` A. The
focused test passed. This was candidate-only scope-isolation evidence until
the matched IPv6 stale schedule above.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-covering-lower
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding s05_ecs_001_covering_client_uses_ingress_address_for_cache_selection -- --exact
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_uses_covered_socket_client_for_cache_selection -- --exact
cargo +1.99.1 test --locked --offline -p tdns-resolver --test stale_forwarding s05_ecs_001_stale_lookup_keeps_upper_client_out_of_lower_scope -- --exact
```

## Exact-source UDP client-wire control

The [wire inputs](resolver-ecs-special-wire-inputs.json) repeat the five direct-cache scenarios. The `/25` query uses the prefix-canonical address `198.51.100.0` so its serialized ECS option has zero bits beyond the source prefix; the direct API fixture used `198.51.100.8`. Both addresses lie in the same stored `/24`. The synthetic ECS address differs from the loopback socket peer; this control tests the server policy that accepts the supplied ECS address, as permitted by RFC 7871 §7.3.2. The `/23` miss receives a synthetic A answer with TTL 90 from the controlled forwarder. The [wire reference](resolver-ecs-special-wire-reference.json) records exact client queries, client replies, direct cache state, controlled peer request and response bytes, and source endpoints. The peer observer received its positive marker before capture; each row includes a 50 ms quiet window. The original UDP server returned cached `192.0.2.24`, TTL 120 and public ECS scope `/24` for both `/24` and `/25` queries, with **zero observed peer requests** in each window. The `/23` control missed, sent exactly one ECS `/23` query to the forwarder, and returned its `192.0.2.99`, TTL 90, scope 0 answer. The covering `/16` and maximum `/32` controls returned their primed cache answers with zero peer requests.

Two paired captures of the frozen input used four independent processes (`1119775`, `1119824`, `1119919`, `1119964`). Both normalized reports match byte for byte with SHA-256 `78ff2fb74e4fedb2ce326da6d04077d9db6161642e03aba86144f203760c0157`. The comparator validates complete query bytes, parsed response sections, ECS option bytes, peer question and synthetic answer, positive observer control, loaded assembly SHA-256 and process independence. It checks the peer's random DNS ID against its response and the source as an actual loopback port before masking those two fields in the committed report. It rejected eight mutations to client A data, client ECS scope, peer ECS, observer control, hidden peer count, peer source, assembly digest and process identity. Exact raw packets remain ignored in `.reference/resolver-ecs-special-wire-runs/`. The first wire run used a `/25` address with nonzero bits beyond the prefix and exited after capture because its comparator was absent; the corrected canonical input supersedes it. Two earlier paired canonical captures (`1116089`, `1116153`, `1116246`, `1116294`) had identical typed rows and provenance; their report digest differed only because JSON whitespace in the input was reformatted before the frozen runs.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-special-wire
python3 -B tools/reference/verify_evidence.py
```

This establishes a wire-level compatibility difference for the pinned server: it serves the exact-source-only entry to `/25` without contacting the forwarder. It also confirms that its `/24` cached client reply advertises the storage prefix rather than the upstream `/32` scope. The Rust daemon replay below resolves `/25` through its controlled peer and retains the upstream reported scope for an eligible cached `/24` reply. The rest of the original five-scenario schedule and independent review remain open before Q043 closes.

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

This is a synthetic loopback client and peer, not the public issue reporter's unpublished sequence. It establishes the pinned server's result for these exact live inputs, with measured zero upstream activity. The matched daemon replays above compare the normal resolver path for narrow-first IPv4 and IPv6 schedules. The broad-first normal path is measured below; the separate expiry and shadow-view controls retain their own evidence.

### Broad-first normal resolver control

The [reverse-order input](resolver-ecs-overlap-reverse-inputs.json) sends an ordinary `/24` ECS query from `198.51.101.0` and receives `192.0.2.16` with scope `/16`. It then queries `198.51.100.0/24` twice while the broad entry is live. The [pinned report](resolver-ecs-overlap-reverse-reference.json) records one peer request for the first query and **zero** for each later query. All three client replies contain `192.0.2.16`, TTL 120 and public scope `/16`. The original retained one unexpired `198.51.0.0/16` entry; the peer never received the proposed narrower answer. A broad-first pair therefore cannot populate both overlapping entries by ordinary queries while the broad entry remains live. The direct-cache and separately primed wire captures above remain the evidence for both insertion orders with two entries present.

Two isolated pairs of original .NET 10 processes (`2092987`, `2093037`; `2093732`, `2093781`) produced byte-identical normalized reports, SHA-256 `f67e5a5fae049cfb4ae9dd4bf9d98eaf3b62d9df1b94e259fff745f0b1e49e99`. The comparator checks exact client and peer DNS packets, the sole retained entry, loaded assembly identities and digests, the positive peer observer, peer source and quiet window. It rejected eight mutations, including a hidden narrow peer request and a reused process. The first pair captured successfully but exited because the comparator was not yet present; its raw observations were preserved under ignored `.reference/resolver-ecs-overlap-reverse-runs/` and later passed the completed comparator. The [Rust daemon regression](../../crates/tdnsd/tests/forwarding_config.rs) replays the frozen client packets with the same peer response and observes the same `[1, 0, 0]` peer sequence, A answer and scope. This establishes the sequential broad-first path; the concurrent broad-first dual-entry selection is measured above. Q043 and independent review remain open.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-overlap-reverse
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_broad_first_prevents_narrow_peer_fill -- --exact
python3 -B tools/reference/verify_evidence.py
```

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

[S05-VIEW-001/002](RESOLVER-VIEWS.md) separately capture the Advanced Forwarding app, client packets, controlled peers and warm-cache variation for two views. The direct shadow-view control here does not measure peer traffic; the joint client-wire capture below adds public ECS and peer observations. The Rust production cache must represent the view independently of public ECS and retain both entries under concurrent first writes; the existing view captures observed possible original-server entry loss during that race.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-views
python3 -B tools/reference/verify_evidence.py
```

## Original public ECS plus private forwarding views

The [joint inputs](resolver-ecs-joint-inputs.json) send the same public IPv4 ECS `198.51.100.8/24` from clients `127.0.0.31` and `127.0.0.32`. The pinned Advanced Forwarding app assigns separate private `/32` shadow markers and UDP peers. Both controlled peers return their view's distinct A answer with TTL 60 and **no upstream ECS option**. The [normalized reference](resolver-ecs-joint-reference.json) covers both client send orders. Each cold request reached its own peer, retained the correct view entry and returned public ECS scope 0. Both warm requests used their view's cache entry with zero observed peer requests after positive peer controls and a 50 ms quiet window. The warm replies preserved the A answers and TTL but changed public ECS scope to 32. The response's public ECS address remained `198.51.100.0`; its `/32` scope length matched the private view marker length. Inferring that the marker caused the scope change is supported by the [pinned cache response construction](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L1070-L1091) and these paired observations, but the capture does not trace the internal assignment instruction.

Two paired captures used eight independent .NET processes (`1088937`, `1089007`, `1089109`, `1089178`, `1089353`, `1089404`, `1089453`, `1089502`). Reprocessing both raw capture sets with the extended comparator produced byte-identical normalized reports with SHA-256 `47ff3ccd53b117f2a49388995cccaef0dfa139e136dbbaa2e159d7e45a86bb4a`. A fresh paired capture in processes `1517904`, `1517964`, `1518024` and `1518086` matched those normalized bytes. Removing the newly preserved client query bytes and seventh control reproduces the previous frozen report exactly. The comparator independently parses exact client queries, client replies and controlled peer packets; checks loaded assembly digests, routes, source endpoints, both retained cache entries and the peer observer; and rejects seven changes to query bytes, scope, peer label, public ECS observation, view cache, assembly digest and process identity. Random peer DNS IDs and UDP source ports are validated against their paired packets and endpoints before the normalized report omits them. An early disposable run exited because its comparator file was absent; the raw captures remain ignored and are not part of the frozen report.

A matched Rust daemon trial now repeats both client orders from those pinned
inputs with separate loopback clients and controlled peers. Each cold request
reaches only its selected peer, each warm reply retains its own view's A answer
with positive remaining TTL at most 60, and no warm peer request appears
during the 50 ms observation window.
Rust returns public ECS source `/24`, scope 0 on both phases; the pinned
server returned scope 0 cold and scope `/32` warm. The original comparator
validated and preserved the exact client query bytes from the paired processes.
The Rust trial sends those frozen bytes for
both cold and warm requests. The daemon socket test does not inspect internal
cache occupancy.

An in-process [resolver replay](../../crates/tdns-resolver/tests/ecs_forwarding.rs)
and [daemon route replay](../../crates/tdnsd/src/dns.rs) use the frozen joint
client packets in both view orders. One controlled peer returns each view's
distinct reference A answer without ECS; the Rust resolver sends the explicit
public `/24` ECS upstream. The production route cache count grows from one to
two after the cold reads and stays two after the warm reads in each order.
Each warm view returns its own answer with public scope zero and no new peer
packet in the 50 ms observation window. These in-process checks observe the
cache count; the separate daemon socket replay checks route choice and client
wire but does not expose that process's internal entries.

The trial also observes a separate upstream difference. The pinned Advanced
Forwarding peer query omitted public ECS. Rust sends the explicit client
`198.51.100.0/24` ECS to the selected peer, with source `/24`, scope 0;
neither peer receives the private `127.0.0.31/32` or `127.0.0.32/32` view
marker. `S05-ECS-VIEW-UPSTREAM` records this as a pending intentional
deviation: it permits a selected forwarder to tailor its answer to the
client-supplied prefix while respecting that prefix length. The extra
upstream disclosure and its acceptability still require independent review.

```sh
bash tools/reference/capture_resolver_views.sh --ecs-joint
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference
cargo +1.99.1 test --locked --offline -p tdnsd --bin tdnsd dns::tests::s05_ecs_001_daemon_route_keeps_two_private_view_cache_entries -- --exact
```

[RFC 7871 §7.3](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3) says a response without ECS from upstream is treated as scope 0. A response scope longer than the query source is permitted by §7.2, so the pinned `/32` warm value is a semantic provenance difference, not a malformed ECS option. The [Rust rule](../../crates/tdns-cache/src/ecs_cache.rs) derives the public response scope only from actual upstream ECS provenance: absent upstream ECS yields scope 0 for both cold and warm replies, while no client ECS yields no public option. Its differential regression checks four warm-scope differences in the frozen joint report. The cache retains this provenance; a synthetic daemon route replay below now checks it on integrated DNS wire.

For `technitiumdns-rs`, keep genuine ECS separate from private `PolicyViewId`. The [Rust selector and admission rule](../../crates/tdns-cache/src/ecs_cache.rs) choose the longest live covering scope among entries isolated by query tuple and view, consult exact-source entries only when no covering scope matches, and classify upstream source/scope for storage. The cache enforces that partition and keeps route and validation generations in its key. The explicit-peer forwarder and its UDP/TCP daemon routes use it. The project-owned [`--resolver-config` UDP/TCP path](NATIVE-ECS-BOUNDARY.md) now has opt-in ECS forwarding and scoped cache selection. Encrypted and iterative ECS-enabled native routes remain disabled pending their own wire and validation matrices; broader matched behavior remains in S05.

A source review against [RFC 7871 §7.3.2](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3.2) confirmed a subtle selector rule: the incoming SOURCE PREFIX-LENGTH is initially ignored for a covering cache entry; it matters for the exact-source fallback only when no covering entry matches. The focused `covering_lookup_ignores_client_source_length_before_exact_fallback` regression uses the same chosen client address with absent, /0, /16 and /24 source metadata, and checks that a live /24 covering entry wins over a /16 covering entry and a /16 exact-source entry. A separate exact-source-only check requires equality of source lengths. This is a component rule, not a new daemon or original-server observation; Q043 remains open.

These are deliberate standards-oriented compatibility deviations from the pinned C# cache behavior, not claims that the original server has been fixed. The original cache and wire results and RFC expectations are recorded separately. Do not change the Q025 resolver trial to treat public ECS as a view marker. The [backend selection](RESOLVER-BACKEND-DECISION.md) does not close Q043 or this case; the complete matched daemon matrix and independent reviewer decisions remain required.

| Deviation field | Recorded decision for `S05-ECS-001` |
|---|---|
| Exact cases and fields | `ipv4-broad-then-narrow`, `ipv4-narrow-then-broad`, `ipv6-broad-then-narrow`: selected A address and response ECS scope. `expired-broad-live-narrow`: direct cache hit, client A address, TTL, response ECS scope and peer request count. |
| Pinned original | Live overlaps: IPv4 `192.0.2.16` with /16 scope in both orders; IPv6 `192.0.2.48` with /48 scope. Direct lookup and client wire agree, TTL 120 and no peer request. Expired broad/live narrow: direct lookup misses despite a retained live /24; one peer query yields `192.0.2.99`, TTL 90, scope 0. |
| Intended Rust result | Live overlaps: IPv4 `192.0.2.24` with /24 scope in both orders; IPv6 `192.0.2.56` with /56 scope. In the matched natural-expiry daemon schedule, expired broad/live narrow returns cached `192.0.2.24` with /24 scope, remaining TTL 2–4 and no peer request; the outside-narrow retry reaches the peer once. The full ECS matrix remains open. |
| Reason | RFC 7871 §7.3.2 selects the most specific eligible covering scope. A broader answer can be wrong for the narrower subnet even while its own cache entry remains live. |
| Review decision | Pending. The selector and matched IPv4 and IPv6 daemon replays exist; independent deviation review and S05 approval do not. |
| Regression | `crates/tdns-engine/tests/ecs_reference.rs` asserts the three live-overlap differences, one expiry difference and three matching controls against frozen independent references; `ecs_cache.rs` covers expiry, exact-source fallback and IPv6. The daemon replay above checks natural expiry against the frozen client-wire schedule. |
| Re-evaluation | Repeat reference capture if the pinned upstream, eligibility rules or RFC interpretation changes; review again after cache integration, upstream ECS scopes across private views, or a proposed return to the original behavior. |

| Exact-source deviation field | Recorded decision for special `S05-ECS-001` trials |
|---|---|
| Exact cases and fields | `special-longer-source`: direct and client-wire cache hit, A address, TTL, public scope and peer count for client source `/25` against stored response source `/24`, scope `/32`. `special-exact-source`: direct and client-wire public scope for source `/24`. |
| Pinned original | Direct and UDP client-wire `/25` receive cached `192.0.2.24`, TTL 120, scope `/24`, with zero measured peer requests on wire. Exact `/24` also receives that answer and scope with zero peer requests. `/23` misses and sends one peer query; its forwarded reply has A `192.0.2.99`, TTL 90, scope 0. |
| Intended Rust result | `/25` misses this exact-source-only entry and resolves through a controlled peer; exact `/24` uses it and retains upstream reported scope `/32` separately from the `/24` storage key. The `/23` shorter-source control also misses and resolves through the peer. The covering `/16` wins before the exact-source entry, and the maximum-source `/32` entry serves cold and warm `/32` queries. All five pinned client query forms passed daemon socket regressions with separate controlled priming schedules. |
| Reason | RFC 7871 §7.3.1 restricts source-shorter-than-maximum, scope-longer-than-source entries to equal client source lengths. Preserving the upstream scope avoids presenting the cache key as the upstream scope. |
| Review decision | Pending. Original client wire and peer count, Rust daemon replies and peer count are measured for all five query forms. The covering-before-special case now has a matched normal resolver priming sequence. The maximum-source case still compares direct original priming with Rust peer priming; independent review and S05 approval remain open. |
| Regression | `ecs_reference.rs` asserts one selection difference and one scope difference against the independently captured direct reference, then checks the prefix-canonical `/25` wire input against the Rust admission rule and original client-wire result. `ecs_cache.rs` tests exact, longer and shorter source lengths, the covering fallback and invalid bounds. |
| Re-evaluation | Rerun the pinned reference and review if the original revision, configured maximum, ECS response interpretation or Rust cache backend changes. Repeat through the integrated Rust resolver with client and controlled-peer packets. |

| Public response-scope deviation field | Recorded decision for joint `S05-ECS-001` trials |
|---|---|
| Exact cases and fields | `view-a-then-b` and `view-b-then-a`, both views: public response ECS scope on warm cache hits. Client source remains /24, A data and TTL remain view-specific, and warm peer count remains zero. |
| Pinned original | Cold replies advertise scope 0; warm replies advertise scope 32 after peers returned no ECS. Both views keep their correct A data and TTL 60. |
| Intended Rust result | Scope 0 on both cold and warm replies when the upstream response had no ECS; the private `PolicyViewId` remains a separate cache namespace and does not supply a public scope. |
| Reason | RFC 7871 §7.3 treats absent upstream ECS as scope 0. Advertising the private marker length as a public scope misstates the response's public ECS provenance and may prompt unnecessarily specific future queries. |
| Review decision | Pending. The cache keeps scope metadata and the differential regression exists. The daemon replays the frozen original client packets in both view orders and checks view-specific A data, peer selection, cold/warm TTL bounds, public ECS source and scope, and warm peer silence. In-process resolver and daemon-route replays count two retained private-view entries. Rust returns scope 0 on both phases where the original returns scope 32 warm. Separate-process daemon internals remain unobserved; independent review and S05 approval remain open. |
| Regression | `crates/tdns-engine/tests/ecs_reference.rs` checks the four warm differences against the independently captured reference. `ecs_cache.rs` checks absent, explicit and no-client ECS cases. |
| Re-evaluation | Review again if upstream ECS scope is present, the pinned server or RFC interpretation changes, or the Rust resolver integrates this rule. |

At that earlier review, verification on Rust 1.99.1 passed `cargo +1.99.1 test --locked --offline -p tdns-engine ecs_cache` (six tests), `cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference` (five tests), the locked offline workspace build and test, strict workspace Clippy, `python3 -B tools/reference/verify_evidence.py` (65 comparator tests), and `python3 tools/check_api_plan.py --server .reference/DnsServer`. Integrated Rust DNS replies were unmeasured then; the matched daemon schedules above now measure them. Full compiled decision coverage remains open.

After moving the selector into `tdns-cache`, the 16 December 2026 run passed 11 cache unit tests and seven frozen ECS differential tests, including two new replays through the bounded cache. The locked offline workspace build and test suite, strict Clippy, 65 offline evidence tests and the upstream API plan checker also passed. The new cache tests cover private view and generation separation, overlapping scopes, exact-source misses, reported-scope provenance, expiry and entry/declared-byte limits. That run did not measure integrated DNS replies or actual resident memory; later matched daemon schedules above measure the replies, while resident memory remains a separate S15 concern.

A later S05 increment added a typed [ECS wire boundary](../../crates/tdns-wire/src/datagram.rs) and an [exact option-length check](../../crates/tdns-wire/src/datagram/ecs_wire.rs). It reads the five frozen original client packets, keeps the query's canonical ECS address and source, and can shape the exact `/24` response with the upstream `/32` scope while preserving the original question and A record. A mismatched reply cannot receive that scope. Rust-only negative controls reject duplicate ECS options, noncanonical prefix bits, a nonzero query scope and surplus ECS address bytes. The surplus-byte control first confirms that Hickory's typed decoder accepts the mutated packet, then requires `Datagram::decode` to reject it; this closes a local codec gap, not an observed original-server comparison. The malformed-input dispositions need paired original observations before being treated as reviewed compatibility deviations.

The [first resolver path](../../crates/tdns-resolver/src/lib.rs) now joins the cache and wire rules over an explicit controlled UDP forwarder. The [loopback replay](../../crates/tdns-resolver/tests/ecs_forwarding.rs) sends the frozen `/24` and prefix-canonical `/25` Q043 queries to a responding peer. A `/24` source with upstream scope `/32` enters the exact-source cache, and a new-ID warm `/24` returns the cached A with scope `/32` and zero observed peer requests through 50 ms. The `/25` query misses that entry, reaches the peer once and returns the peer's `192.0.2.99`, TTL 90 and public scope 0. Another trial passes cold and warm `/24` replies through `tdns-engine::Dispatcher` and verifies the final client packet's scope `/32`. A no-upstream-ECS trial makes two private cache namespaces each fetch once, then return warm scope 0 with no peer requests. A changed upstream ECS address is rejected without admission, and an expired caller budget sends zero peer packets after a positive observer control. These are Rust candidate observations; the pinned original's corresponding `/25` and warm-view differences remain explicit in the tables above. The daemon now has native single-target UDP/TCP route selection. Full matched overlap, expiry, negative/failure cache, DNSSEC and broader ECS client socket comparisons remain open before Q043 or S05 acceptance.


The native [daemon route replay](../../crates/tdnsd/tests/forwarding_config.rs) now sends the same public ECS `/25` question from two private forwarding views to distinct UDP peers. Both peers observe the capped public `/24` source; neither sees a private shadow marker. Each peer returns a different A answer without ECS. The daemon returns that view's A data with public ECS source `/25` and scope 0 on both cold and new-ID warm replies. A 50 ms peer window after the warm requests sees zero additional packets at either peer. This is an integrated synthetic Rust comparison for the `S05-ECS-VIEW` intended result, not an exact replay of the pinned joint fixture or an independent approval.

A separate Rust daemon control repeats the two private routes with identical
public `/25` client ECS and distinct A answers. The selected peers echo the
capped `/24` source with reported scopes `/24` and `/16`, respectively. In
both cold arrival orders, each client receives its own peer's answer and
reported scope on cold and warm replies, and neither peer receives another
query during the 50 ms warm observation window. This checks that the public
ECS scope does not replace the private view in the cache key. It is a
standards-only candidate control: the pinned Advanced Forwarding path omitted
public ECS on its upstream requests, so it supplies no matched response-scope
reference for this input.

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding
cargo +1.99.1 build --locked --offline --workspace
cargo +1.99.1 test --locked --offline --workspace
cargo +1.99.1 clippy --locked --offline --workspace --all-targets -- -D warnings
python3 -B tools/reference/verify_evidence.py
python3 tools/check_api_plan.py --server .reference/DnsServer
```

The focused resolver test ran five cases; the workspace build and tests, strict Clippy, 65 offline evidence tests and API plan consistency check passed on Rust 1.99.1. The test peer uses a disposable loopback socket. It does not provide original process independence, actual production socket traffic, or S05 acceptance.

### Outgoing ECS source cap and zero-source isolation

The forwarder caps an incoming ECS source prefix at its configured per-family maximum before sending the upstream query, and truncates the transmitted address to that prefix. This follows [RFC 7871 §7.1.1](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.1.1). The client query remains unchanged for cache lookup and reply shaping. The upstream reply must echo the capped source and address; the cache stores the capped source with the upstream's actual reported scope. The earlier Rust-only controlled-peer trial used a `/25` client query with a `/24` configured maximum. The peer observed `/24` with scope zero, the cold and warm client replies preserved source `/25` and reported upstream scope `/32`, and the warm lookup sent zero additional peer queries during a 50 ms observation window.

A new [matched `/24` source-cap input](resolver-ecs-cap-wire-inputs.json) sends that `/25` client ECS question through the pinned server and Rust daemon to controlled UDP peers. The [paired original record](resolver-ecs-cap-wire-reference.json) came from independent processes `1483387` and `1483437`; a second paired capture reproduced its normalized bytes. The comparator checked loaded assembly digests, exact client and peer DNS packets, cache state, peer count and a positive observer control, then rejected seven negative controls. The original sent `/24` ECS upstream and made one peer request. Its cold client reply reported source `/24`, scope `/32`; its warm cached reply reported source `/25`, scope `/24`. The original cache lookup exposed source `/25`, scope `/24` despite the peer's `/32` report. The initial raw capture succeeded but exited at the not-yet-written comparator; that failed run remains under `.reference/` and the completed comparator later passed it.

The [matched Rust daemon regression](../../crates/tdnsd/tests/forwarding_config.rs) sends the frozen original client query bytes with the same `/24` maximum. Its peer observes `/24` ECS and returns source `/24`, scope `/32`. The Rust cold and warm replies both preserve the client source `/25` and actual upstream scope `/32`, with one peer request total. This is the pending `S05-ECS-CAP-REPLY` improvement in the [deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv): the upstream cap matches; the public reply source and warm scope differ. Preserving the reported scope avoids changing the meaning of the peer's answer during cache reuse. It needs independent review and broader ECS matrix reruns before Q043 or S05 acceptance.

The [paired TTL-zero stale refresh](CACHE-ADMISSION-REVIEW.md#pinned-disjoint-ecs-ttl-zero-refresh)
adds a distinct `/25` client-source sequence with two disjoint cached `/24`
scopes. Four pinned original processes kept the disjoint scope warm while a
TTL-zero refresh replaced the first scope internally as stale. The original
again reported public ECS source `/24` on cold replies and `/25` on the warm
disjoint reply; Rust reports `/25` in both phases. This reinforces the
source-cap difference without closing Q043's full route and independent
review requirements.

The [IPv6 source-cap input](resolver-ecs-v6-cap-wire-inputs.json) sends client ECS `2001:db8:1:123::/64` with configured maximum `/56` and a peer response reporting source `/56`, scope `/128`. The [paired pinned record](resolver-ecs-v6-cap-wire-reference.json) came from independent processes `1491647` and `1491695`; processes `1491923` and `1492066` reproduced its normalized bytes. Exact client and peer packets, the truncated upstream address `2001:db8:1:100::/56`, retained cache fields, one peer request and loaded assembly digests passed the comparator, which rejected seven negative controls. The original cold client reply reported source `/56`, scope `/128`; its warm cached reply reported source `/64`, scope `/56`. The Rust daemon received the frozen original client query bytes, sent the same `/56` upstream ECS, and returned client source `/64`, scope `/128` both cold and warm with one peer request. `S05-ECS-V6-CAP-REPLY` records this separate IPv6 deviation pending independent review. The initial paired capture exited only because the comparator file had not yet been written; its raw packets remain ignored in `.reference/resolver-ecs-v6-cap-wire-runs/run.D7DZmq/`. Repeating the IPv4 source-cap and source-zero captures after the runner's IPv6 setting change reproduced both earlier frozen reports byte for byte.

The historical source-bound native daemon [run A](resolver-ecs-v6-cap-native-candidate-9e0d1ad-a.json) and [run B](resolver-ecs-v6-cap-native-candidate-9e0d1ad-b.json) repeated that exact IPv6 client packet schedule through the production `--resolver-config` UDP route. A fresh Rust 1.99.1 `--locked --offline` build in an ignored target directory produced daemon SHA-256 `9adf4b988fc9dee99b52a7e5b225a264b37a815cf320d7ff8f58080cb5306b74` from committed source `9e0d1ad5205b238bc13815f50e3696d72749ed04`. Two distinct loopback-only namespaces and daemon processes (`3925923`, `3926048`) returned the same normalized result: A `192.0.2.56` at TTL 120, client ECS source `/64` and scope `/128` cold and warm, peer ECS source `/56` and reported scope `/128`, one cold and zero warm peer requests. Seven cause-specific controls rejected mutations to the client scope, peer source, peer work, answer, observer, executable digest and process identity. Compared with the pinned original, only cold client source (`/56` versus `/64`) and warm reported scope (`/56` versus `/128`) differ. Direct cache metadata inside the separately launched Rust daemon was **not observed**; zero warm peer work is functional cache reuse evidence, not an internal metadata measurement. The ignored raw runs are `.reference/native-ecs-v6-cap-runs/run.vlahxnxj/` and `run.2ovkkicm/`. The earlier attempt to build from concurrent uncommitted resolver edits failed at an unresolved `RRSIG` import before any DNS traffic. That build interruption is not a candidate behavior observation.

The pre-native-UDP [run A](resolver-ecs-v6-cap-native-candidate-6eda51f-a.json) and [run B](resolver-ecs-v6-cap-native-candidate-6eda51f-b.json) used a low-debuginfo, nonincremental fresh build at source `6eda51f9eff5fd44919f30352dad6000fafc1151`; daemon SHA-256 was `3c061707479c68310a8f98d062510daf5f8dd12215885ed6b896c7f8ed422c70`. Distinct loopback-only processes `4080420` and `4080468` repeated the original's exact client and peer packet schedule, rejected the same seven controls, and returned normalized answers and original comparisons identical to the earlier Rust pair. Raw runs remain ignored under `.reference/native-ecs-v6-cap-runs/run.tcsm8g9l/` and `run.ubiooe7q/`. The offline verifier checks those committed historical source blobs without claiming current freshness.

The historical `a515079` [run A](resolver-ecs-v6-cap-native-candidate-a515079-a.json) and [run B](resolver-ecs-v6-cap-native-candidate-a515079-b.json) used a fresh locked offline Rust 1.99.1 build at source `a51507983697cb76a56d89f2f7d831b7b3f97b48`; immutable daemon SHA-256 was `aafa8693e604d9c09698982525aed3888eaabee5ce62c4f4261f4bd02feda86d`. Distinct loopback-only daemon PIDs `1617` and `1673` repeated the original's exact IPv6 client and peer packets, rejected the same seven controls, and returned the same normalized answers and original comparison as both historical Rust pairs. Report SHA-256 digests are `a024947617d70cb916e2aa4ec168b6635265464ac01d6b611286bc1b689c826b` and `8e9b31a5831f39a98aefb2ecdde1c870a98da127ee8921d505e1db38a6658ba6`. Raw runs remain ignored under `.reference/native-ecs-v6-cap-runs/run.vzavpfko/` and `run.kupjx7k0/`; only normalized reports are committed. The earlier [IPv6 run A](resolver-ecs-v6-cap-native-candidate-a.json) and [run B](resolver-ecs-v6-cap-native-candidate-b.json) at source `d6f6b90b9ab85f46ada56bccd4a88c094c49da36` used immutable daemon SHA-256 `d25dbd9fa70929085806f46754bd50dcb03480401fcb49f4cf84cbe2c574e3b2`, distinct PIDs `172240` and `172313`, and matched the original comparison and all historical Rust outcomes. Seven controls rejected. Normalized report SHA-256 digests are `8bf31593a36740390d62cee87ed90eedc3284ecb1909e0e9c9c3b597e6ae53e5` and `d47a6d16d23b350570dcf07164491969423b863756d740457cd022de4771ba84`; the `e3db628` pair remains historical. Raw runs remain ignored under `.reference/native-ecs-v6-cap-runs/capture.iPMm4m/`. These historical runs contain no direct Rust cache metadata. The [later native-cache pair](cache-state/ecs_v6_cap.json) records client /64, upstream /56 and reported /128 separately. `S05-ECS-V6-CAP-REPLY` remains pending independent review.


```sh
bash tools/reference/capture_resolver_reply.sh --ecs-cap-wire
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_caps_upstream_source_and_preserves_reported_scope
bash tools/reference/capture_resolver_reply.sh --ecs-v6-cap-wire
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_ipv6_cap_preserves_reported_scope
bash tools/reference/capture_native_ecs_v6_cap.sh
python3 -B tools/reference/replay_native_ecs_v6_cap.py --historical-report evidence/s05/resolver-ecs-v6-cap-native-candidate-6eda51f-a.json
python3 -B tools/reference/replay_native_ecs_v6_cap.py --historical-report evidence/s05/resolver-ecs-v6-cap-native-candidate-6eda51f-b.json
python3 -B tools/reference/replay_native_ecs_v6_cap.py --compare evidence/s05/resolver-ecs-v6-cap-native-candidate-a.json evidence/s05/resolver-ecs-v6-cap-native-candidate-b.json
python3 -B tools/reference/verify_evidence.py
```

[RFC 7871 §7.3.1](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3.1) also distinguishes an entry stored at `/0` because the query supplied source `/0` from an entry stored at `/0` because the response reported scope `/0`. When the source is `/0` and the upstream reports a narrower scope, the Rust cache admits an exact-source `/0` entry even if the configured maximum is `/0`. The selector unit test confirms that this entry serves `/0` clients and cannot answer clients with source `/24` or without ECS. A [daemon socket regression](../../crates/tdnsd/tests/forwarding_config.rs) configures maximum `/0`, sends `/0` and `/24` client ECS queries, and uses a controlled peer that returns source `/0`, scope `/32`. The `/0` cold and warm replies use one peer request and retain reported scope `/32`; the `/24` request makes a second peer request and receives its distinct answer. A client query with EDNS but no ECS also makes a peer request; its upstream query and client reply omit ECS. This upstream `/0` scope `/32` variant remains a Rust-only standards control because the pinned server stripped ECS from the corresponding upstream query.

A separate `S05-ECS-001` cache regression now inserts both kinds of `/0` entry under one query key in both orders, for IPv4 and IPv6. While the genuinely global entry is live it serves clients with no ECS, source `/0`, or an ordinary source. It reports public scope zero to clients with ECS and no public ECS scope to clients without it. After that entry expires, only source `/0` can use the special entry; its original narrower upstream scope is preserved. This is a Rust-only standards control for [§§7.3.1–7.3.2](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3.2), not a new pinned original observation or Q043 closure. `cargo +1.99.1 test --locked --offline -p tdns-cache s05_ecs_001_global_scope_and_zero_source_entry_remain_distinct` passed one test on the integrated candidate.

The matching Rust resolver trial uses one controlled UDP peer and the same question tuple. A source `/0` reply with reported scope `/32` is cached first; an ordinary source `/24` reply then adds a genuine global scope `/0` entry. The peer receives exactly these two cold queries. A warm `/0` request selects the global answer with scope zero and no further peer packet. After the global entry's one-second TTL expires, a `/0` request selects the surviving exact-source answer with scope `/32` and no peer packet; an ordinary `/24` request then reaches the peer again rather than using that `/0`-restricted entry. This covers the actual resolver cache path and peer count for one IPv4 arrival order. The IPv6 and reverse-order controls remain at the cache boundary, and no matched original server capture exists for this combined schedule. `cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding s05_ecs_001_global_scope_temporarily_precedes_zero_source_entry_on_wire` passed.

The [new direct-cache input](resolver-ecs-zero-coexist-inputs.json) holds one question and inserts a source `/0`, reported scope `/32` answer and a genuine global scope `/0` answer in both orders. Single-entry controls isolate each kind of `/0` response. Every scenario is queried with source `/0` and ordinary source `/24`. The [pinned result](resolver-ecs-zero-coexist-reference.json) retained **one** `/0` entry in all eight cases, always the last inserted answer. After global-first insertion, both client sources received the source `/0` answer; with only that special entry, even the `/24` client received it. The direct cache reported scope zero for that special answer, rather than its upstream scope `/32`. All returned TTLs were 120. This conflicts with [RFC 7871 §7.3.1](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3.1), which distinguishes these two `/0` entry classes and limits the source `/0` entry to `/0` queries. The pinned [`CacheZone.SetRecords`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/CacheZone.cs#L181-L205) dictionary uses only `NetworkAddress` and record type as keys, then [replaces an existing RRset](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/CacheZone.cs#L298-L303) on the same key; this source path explains the observed last-write result. It does not expose a separate exact-source marker.

Two isolated pairs of independent .NET 10 processes (`2050023`, `2050066`; `2050374`, `2050415`) produced byte-identical normalized reports, SHA-256 `c306d0a71d97e310185a2c0b7578bf673fded015432c3e88a0caed0baf25f1dd`. The comparator checks exact scenario membership, query ECS, retained answer and scope, selected answer, TTL, culture, runtime and loaded assembly digests against S00. It rejected six mutations, including a changed assembly digest and reused process. Raw captures remain ignored under `.reference/resolver-ecs-zero-coexist-runs/`. The Rust [frozen differential test](../../crates/tdns-engine/tests/ecs_reference.rs) applies the identical inputs to `ScopedCache`: all eight results follow the separately stated RFC rule, with three selected-answer differences, one response-scope difference and four retained-entry-count differences from the pinned direct cache. The existing Rust resolver packet trial gives one source-zero-first candidate path and peer count.

The [client-wire input](resolver-ecs-zero-coexist-wire-inputs.json) repeats the eight direct-cache scenarios through the original UDP server with one controlled peer and a synthetic fallback A answer, `192.0.2.99`, TTL 90. The [normalized wire report](resolver-ecs-zero-coexist-wire-reference.json) records two independent pairs (`2065015`, `2065109`; `2066710`, `2066762`) with byte-identical SHA-256 `ca6244ceeba354cc2ac1c35dc83508f4431e2f03b37ae83151274e6f21af01e3`. In **all four source-zero client cases**, the original server bypassed its primed cache, sent one peer request **without ECS**, and returned the peer's fallback answer with scope zero. In **all four ordinary `/24` cases**, it sent no peer request and returned the sole retained `/0` entry, including the source-zero answer when that entry was inserted last. Thus the original direct `CacheZoneManager.Query` result is not the final client behavior for source-zero requests. The comparator checks the exact client and peer packets, direct-cache state, endpoint and peer count, observer control, culture and loaded assembly SHA-256, and rejects six mutations. The first exploratory run in `.reference/ecs-zero-coexist-probe/` exited because the old observer assumed every primed entry must be a cache hit; that failed observation is preserved outside Git. Raw successful captures remain ignored under `.reference/resolver-ecs-zero-coexist-wire-runs/`. The Rust resolver coexistence trial remains a standards-oriented candidate result, not a paired full-daemon replay of this primed original state. Independent deviation review and the broader Q043 matrix remain open.

The [integrated daemon regression](../../crates/tdnsd/tests/forwarding_config.rs) now sends the first four frozen client query packets through a normal Rust forwarding route. Its controlled peer first returns the source `/0`, reported scope `/32` answer and then the genuine global scope `/0` answer, both at TTL 120. It measures two cold peer requests with ECS sources `/0` and `/24`. Both subsequent warm requests, including source `/0`, return the global A answer and scope zero with no peer request in the observed quiet windows. This confirms coexistence and selection in the integrated Rust daemon. The original report flushed and directly primed its cache before **each** row, whereas this candidate regression builds a chronological cache via real peer replies; these setup differences prevent an exact per-row client comparison. The matched chronological capture and replay below address that setup gap. A focused `cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_keeps_zero_source_and_global_entries_distinct -- --exact` passed. The first compile attempt failed on an ambiguous test-only `parse()` call; the corrected run passed. Q043 remains open for the full matched matrix and independent review.

`S05-ECS-ZERO-COLLISION` in the [deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv) now distinguishes the direct-cache collision from source-zero client bypass and ordinary `/24` reuse. Re-evaluate it after an upstream source revision, an integrated matched replay, or a change to the RFC interpretation.

### Chronological source-zero and global peer fill

The [new input](resolver-ecs-chronological-inputs.json) sends four consecutive client queries for the same name through the pinned server's default UDP forwarder, without direct cache injection. The controlled peer first returns `192.0.2.10` with client source `/0` and reported scope `/32`, then returns `192.0.2.20` with client source `/24` and global scope `/0`. Both answers have TTL 120. The final source `/0` and ordinary `/24` queries are warm reads. A disposable peer fallback answer, `192.0.2.99`, would expose an unexpected forwarded query.

The [pinned report](resolver-ecs-chronological-reference.json) records peer counts `[1, 1, 0, 0]`. The original omits ECS on the first upstream query, retains the first answer as an **untagged** cache record, and retains the second as a genuine `0.0.0.0/0` record. Its warm source `/0` reply returns the first `192.0.2.10` answer **without ECS**; its warm ordinary `/24` reply returns the global `192.0.2.20` answer with scope 0. This is a chronological cache state, not the direct-insertion collision above. The comparator checks exact client and peer packet bytes, retained cache state after each step, source endpoints, loaded assembly hashes, independent processes, an active peer observer and a 50 ms quiet window. It rejected eight mutations. Two isolated captures used processes `2190068`, `2190114`, `2190351` and `2190399` and produced the identical normalized SHA-256 `d6962425059e6ecd1d9042d385b47cc2f8d56752c6b7794b5df3af59bf8ed803`. The first run initially exited only because the comparator file was absent; its raw observations were retained and passed the completed comparator. Both raw run directories remain ignored under `.reference/resolver-ecs-chronological-runs/`.

The [matched Rust daemon regression](../../crates/tdnsd/tests/forwarding_config.rs) replays the four frozen client packets against the default UDP peer, with the same peer answers, ECS scopes, TTL and source-maximum setting. It sees two cold peer queries, including an explicit source `/0` ECS on the first; both warm queries send zero peer packets through 50 ms. Rust returns the global `192.0.2.20` answer with ECS scope 0 to the warm source `/0` client. This keeps the genuine global entry eligible, preserves the client's ECS response contract, and avoids sending client address bits upstream. The original and Rust differ on that warm answer and option, and on the first upstream ECS option. The separate daemon process does not expose its internal cache entries; zero warm peer requests and selected replies are the external evidence. An [in-process daemon route replay](../../crates/tdnsd/src/dns.rs) uses the same four frozen client packets, peer answers and ECS scopes. Its production cache entry count is 1, 2, 2, 2 across the sequence, matching the original's retained-entry counts while retaining distinct source-zero and global entries in Rust. It also checks the configured source `/0` and `/24` sent to the peer, both candidate client answers and ECS scopes, and zero warm peer packets. This count does not expose the separate process's cache contents or establish identical entry semantics. Exact warm TTL seconds are time-dependent: both captures and the Rust tests require a positive TTL no greater than 120, while the comparator verifies the original's 119–120 second range. Independent deviation review and the broader Q043 matrix remain open.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-chronological
PYTHONPATH=tools/reference python3 -B -m unittest test_compare_resolver_ecs_chronological
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_chronological_zero_and_global_default_peer -- --exact
cargo +1.99.1 test --locked --offline -p tdnsd --bin tdnsd dns::tests::s05_ecs_001_daemon_route_keeps_source_zero_and_global_entries -- --exact
```

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-zero-coexist
bash tools/reference/capture_resolver_reply.sh --ecs-zero-coexist-wire
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdns-engine --test ecs_reference s05_ecs_001_source_zero_and_global_entries_replay_the_pinned_difference
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding s05_ecs_001_global_scope_temporarily_precedes_zero_source_entry_on_wire
```

The [source-zero pinned input](resolver-ecs-zero-wire-inputs.json) sets the original server's maximum to `/0`, sends source `/0` ECS from the client, and gives its controlled peer an A answer with no ECS. The [normalized reference](resolver-ecs-zero-wire-reference.json) records two independent processes (`1489768`, `1489814`); a second pair (`1489974`, `1490073`) reproduced the normalized bytes. The comparator checks exact client and peer packets, loaded assembly SHA-256, one peer request, a positive observer control and the direct cache query result, and rejects seven negative controls. The original forwarded **no ECS**. Its cold client reply carried source `/0`, scope `/0`; its warm client reply omitted ECS. The direct `CacheZoneManager.Query` call returned no answer for the submitted ECS question, although the normal warm client request received the cached A answer without another peer query. The first run in `.reference/resolver-ecs-zero-wire-runs/run.52dUT5/` failed at the capture runner's incorrect assumption that the peer query must carry ECS. The subsequent `.reference/resolver-ecs-zero-wire-runs/run.veCdps/` captured both processes but exited at the not-yet-written comparator; its raw observations passed the completed comparator. Both failed observations remain ignored locally.

The [matched Rust daemon regression](../../crates/tdnsd/tests/forwarding_config.rs) sends the frozen original client query bytes with the same `/0` maximum. Its peer observes ECS source `/0`, scope `/0`, returns the same A and TTL without ECS, and sees one query total. Rust includes ECS source `/0`, scope `/0` on both cold and warm client replies. `S05-ECS-ZERO-UPSTREAM` documents the deliberate choice to propagate the explicit zero-source privacy limit to the peer; [RFC 7871 §§7.1.1–7.1.2](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.1.1) permit a zero-bit ECS query without revealing client address bits. `S05-ECS-ZERO-WARM` documents the warm reply difference: [§7.2.2](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.2.2) requires an ECS option in the response when the client sent one. Both entries are pending independent review in the [deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv). Q043 and S05 remain open for the broader ECS matrix.

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_zero_source_entry_only_answers_zero_source_clients
bash tools/reference/capture_resolver_reply.sh --ecs-zero-wire
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_zero_source_replays_pinned_client_query
python3 -B tools/reference/verify_evidence.py
```

Focused verification: `cargo +1.99.1 test --locked --offline -p tdns-wire --test datagram outgoing_ecs_cap_truncates_address_without_changing_client_query` passed one test; `cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding` passed six tests; `cargo +1.99.1 test --locked --offline -p tdns-cache` passed 12 tests. These are candidate observations only.

At that earlier increment, the locked offline workspace build and test suite, strict Clippy, 65 offline evidence tests and API plan consistency check passed. The API checker reported 287 pairs, one fallback, 62 matching client paths, two variants and eight scenarios; client source comparison was skipped because no optional client path was supplied. The matched `/0` observation and daemon replay above supersede the former reference gap for the no-ECS peer reply variant.

### First overlapping-scope resolver packet run

The [controlled-peer regression](../../crates/tdns-resolver/tests/ecs_forwarding.rs) admits a `/24` narrow response for `198.51.100.0/24`, then a `/16` broad response from `198.51.101.0/24`, which lies outside the narrow range. Both use the same question tuple and private namespace. The next `198.51.100.0/24` query receives cached `192.0.2.24` with public scope `/24` and zero observed peer requests during the 50 ms window. The [pinned direct-cache run](resolver-ecs-reference.json) selected `192.0.2.16` for the same insertion order and overlapping scopes. This earlier candidate run sets the broad TTL to one second to exercise expiry, whereas the pinned overlap run used TTL 120 for both entries. The matched live daemon schedule above now closes its narrow-first live-selection reference gap; the expiry timing comparison remains separate.

After 1.1 seconds, the overlapping client still receives `192.0.2.24` with no peer request. An outside-range query then sends one new peer request and receives the broad response, confirming that the broad entry had expired. The [pinned expiry wire run](resolver-ecs-expiry-wire-reference.json) sent one peer request and returned `192.0.2.99` instead of its still-live narrow entry. This earlier Rust trial uses a shorter broad TTL and a different peer response; the matched natural-expiry resolver schedules above now close the timing gap in both expiry directions. Independent review remains open.

The [earlier opt-in daemon process run](DAEMON-FORWARDING.md) also sends a synthetic client `/25` query through the actual UDP listener. Its controlled peer receives canonical `/24` ECS, while the daemon returns client source `/25` and upstream scope `/32` on cold and warm replies, with no second peer packet through the measured quiet window. The matched original `/24` maximum trial and exact-input Rust replay above supersede its former reference gap.

## Daemon exact-source packet path

The daemon now accepts validated `--ecs-max-v4 0..32` and
`--ecs-max-v6 0..128` settings. Defaults remain `/24` and `/56`.
The [daemon regression](../../crates/tdnsd/tests/forwarding_config.rs)
sets the original trial's IPv4 maximum `/32`, sends the exact frozen `/24`
and `/25` client query bytes from the [pinned original wire record](resolver-ecs-special-wire-reference.json),
and uses a loopback UDP forwarding peer. The peer first returns
`192.0.2.24`, TTL 120, with ECS source `/24` and reported scope `/32`.
The daemon's cold and warm `/24` replies carry scope `/32`; the warm request
causes zero observed peer queries in a 50 ms window after the positive peer
control. The `/25` query reaches the peer once and returns `192.0.2.99`,
TTL 90, with public scope 0. The pinned original answered its `/25` query
from the `/24` cache entry with `192.0.2.24`, TTL 120, scope `/24` and no
peer request. [The normalized candidate record](resolver-ecs-daemon-exact.json)
keeps those observations separate.

A second daemon trial starts with a fresh cache, primes the same `/24` exact-source
entry and sends the pinned [shorter `/23` query](resolver-ecs-special-wire-reference.json).
The controlled peer receives canonical `198.51.100.0/23` once and returns
`192.0.2.99`, TTL 90, without ECS. The Rust client reply has the same A data,
TTL and public scope 0 as the pinned original's `/23` wire observation.
The fresh cache keeps this matching control independent of the `/25` trial's
scope-zero peer answer. Each trial measures zero additional peer requests
through a 50 ms window after its miss response.

A [matched three-query covering schedule](resolver-ecs-special-covering-live-inputs.json)
primes the exact-source `/24` answer with upstream scope `/32`, then primes
the covering `/16` answer by asking from `198.51.101.0/24`, outside the
exact-source range. The [pinned normal resolver record](resolver-ecs-special-covering-live-reference.json)
retains both A entries live at TTL 120 and returns cached `192.0.2.16`,
TTL 120, public scope `/16` to the final client without a third peer query
in the measured 50 ms window. Independent processes `1506250`, `1506299`,
`1506428` and `1506475` produced the same normalized result. The comparator
checks all three exact client queries and replies, priming peer packets,
retained scopes, loaded assembly SHA-256, source endpoints and observer
control; it rejected eight mutations. The first paired capture exited
only because the shared comparator did not yet accept the `/32` maximum;
its preserved raw files passed the completed comparator. Existing IPv4 and
IPv6 live-overlap reports remained byte-for-byte identical after this
comparator extension.

The Rust daemon replays the frozen client query bytes and gives its peer
the same A answers, TTLs and ECS source and scope fields. It also returns
the broad `192.0.2.16` with public scope `/16` and zero third peer requests;
an additional outside-narrow query receives the retained broad answer
without another peer request. This closes the normal resolver priming gap
for this control. The original reports both retained scopes; the daemon
socket test proves selection and peer activity without inspecting internal
cache occupancy.

An earlier synthetic version of this trial failed before observing the second
peer request. `EdnsOptions::insert` appended an ECS option to the cloned
query, so its first ECS option still named `198.51.100.0/24`. The diagnostic
run decoded that unchanged first option; removing the old option before
inserting `198.51.101.0/24` corrected the synthetic query. The failed test
observations were fixture construction errors, not evidence of a daemon
cache miss or hit. The matched replay above supersedes the synthetic query
construction and sends only the independently captured reference packets.

A fourth [matched maximum-source input](resolver-ecs-max-source-wire-inputs.json)
sends `198.51.100.8/32` with maximum `/32` through the pinned server's
normal UDP resolver. Its peer returns `192.0.2.32`, TTL 120, source and
scope `/32`. The [paired reference](resolver-ecs-max-source-wire-reference.json)
records one peer request, a retained `/32` cache entry, and identical cold
and warm A answers and ECS `/32` source and scope. Independent process pairs
`1508065`/`1508112` and `1508220`/`1508267` produced byte-identical
normalized reports. The comparator checked exact client and peer packets,
cache state, loaded assembly SHA-256, source endpoints and observer control;
it rejected seven mutations. The initial paired run exited at the old
comparator's fixed `/25` profile; its preserved raw observations passed
the extended comparator. Replaying a prior `/25` capture after that change
reproduced its frozen report byte for byte.

The Rust daemon sends the frozen `/32` client query bytes to a fresh cache.
Its controlled peer receives ECS `198.51.100.8/32` and returns the same
answer and ECS fields. Cold and warm Rust replies retain the A answer and
public `/32` source and scope, and the warm request sends zero peer queries
in the measured 50 ms window. The daemon socket test does not inspect
internal cache occupancy; its hit inference rests on the warm reply and
peer observation.

This verifies the intended `S05-ECS-EXACT` deviation through the daemon
listener and route with a matching source maximum and original query inputs.
The covering and maximum-source trials now replay original normal resolver
priming events. The remaining direct-cache controls use controlled peers in
the daemon and do not compare complete wire bytes, cache occupancy or
additional views. Independent review and the full Q043/S05 matched run
remain pending. The [deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
still lists this as unapproved.

## ECS REFUSED fallback · pinned reference and candidate observations

[RFC 7871 §7.3](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.3)
requires an ECS-aware resolver to retry a REFUSED upstream query without ECS.
The first Rust regression run on the merged candidate failed: the client
received REFUSED and no A answer. After the change, a controlled UDP peer
observes one ECS query followed by one query without ECS under the same
deadline. It returns an unsigned A answer on the second request; the client
receives that answer with public ECS scope zero, and a warm client receives it
without another peer request. A separate control sends REFUSED with a changed
ECS address and verifies that the resolver rejects the reply without issuing
the fallback or caching it. The wire helper test checks that removing ECS
retains the request ID, question, DO flag and an unrelated EDNS option.

The [pinned original-server capture](resolver-ecs-refused-reference.json) uses
the [synthetic input](resolver-ecs-refused-inputs.json) and a controlled peer
in a private loopback namespace. Independent process pairs `1977256`/`1977304`
and `1979830`/`1979878` produced byte-identical normalized results. The first
client query carried `198.51.100.0/24`; the original server sent it to the
peer with ECS. The peer returned REFUSED without ECS. The server retried the
same question without ECS, received `192.0.2.55` at TTL 60, and returned that
answer to the client with ECS source `/24`, scope `/0`. A second client query
received the same A answer and ECS fields with zero peer requests during the
50 ms observed quiet window. The comparator checks the complete client and
peer packets, source endpoints, loaded assembly SHA-256 values, separate
process IDs and positive observer control. Eight mutations were rejected,
including an ECS option retained on the fallback request, a changed REFUSED
response code, a hidden peer request and a changed assembly digest. The first
pair was collected before the comparator existed; its raw files remain ignored
under `.reference/resolver-ecs-refused-runs.0jU1Mz/` and later passed the
comparator. The second pair completed through the documented capture command.

The [matched Rust daemon replay](../../crates/tdnsd/tests/forwarding_config.rs)
uses both frozen original client packets. Its controlled peer receives ECS on
the first query and no ECS on the retry, then the daemon returns the A answer
and public ECS scope zero to both client queries with no extra peer request.
The original server and Rust daemon agree on the observed retry and warm-hit
sequence. This focused match does not close the broader Q043 matrix or S05.
Reproduce the checks with:

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver --test ecs_forwarding s05_ecs_001 -- --test-threads=1
cargo +1.99.1 test --locked --offline -p tdns-wire --test datagram ecs_refusal_retry_removes_only_subnet_option
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_replays_pinned_refused_fallback -- --test-threads=1
bash tools/reference/capture_resolver_reply.sh --ecs-refused
```

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_route_keeps_exact_source_entries_out_of_
bash tools/reference/capture_resolver_reply.sh --ecs-special-covering-live
bash tools/reference/capture_resolver_reply.sh --ecs-max-source-wire
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_covering_scope_precedes_exact_source_entry
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_ecs_001_daemon_max_source_entry_is_covering
cargo +1.99.1 test --locked --offline -p tdnsd --test process rejects_invalid_ecs_source_maxima_before_readiness
python3 -B tools/reference/verify_evidence.py
```

## Refreshed source-bound native ECS pairs

The five linked `--resolver-config` pairs were refreshed after the scoped-cache
correction. Each report retains its own committed source, executable digest and
distinct daemon or runner process IDs. The earlier `fb62623` table and
[pre-scope archives](resolver-ecs-zero-boundaries-native-pre-scope-a.json)
remain historical source-bound observations. The refreshed typed DNS results
agree with their earlier pairs; the iterative normal signed control now also
types the DO=1, A-plus-RRSIG client response under disabled validation.

| Pair | Source | Distinct process IDs | Report SHA-256 A / B | Controls |
| --- | --- | --- | --- | ---: |
| [Zero boundary](resolver-ecs-zero-boundaries-native-candidate-a.json) / [B](resolver-ecs-zero-boundaries-native-candidate-b.json) | `73eead1` | `720132,720133,720295,720296` | `d985ce15… / 3a0d7494…` | 6 report + 2 pair |
| [Private source](resolver-ecs-private-daemon-candidate-a.json) / [B](resolver-ecs-private-daemon-candidate-b.json) | `73eead1` | `727327,727328,727329,727443,727444,727445` | `b350a835… / d4d3cb7c…` | 4 report |
| [IPv6 cap](resolver-ecs-v6-cap-native-candidate-a.json) / [B](resolver-ecs-v6-cap-native-candidate-b.json) | `a4e93b2` | `887702,887773` | `9bbaf527… / a31ff9e6…` | 7 report |
| [Iterative unsolicited ECS](resolver-iterative-unsolicited-ecs-candidate-a.json) / [B](resolver-iterative-unsolicited-ecs-candidate-b.json) | `cc4233c` | `814549,814553,814555,814559,814561,814633,814637,814639,814685,814687` | `1b45477f… / f5b1eec2…` | 6 report |
| [Benchmarking source](resolver-ecs-benchmark-source-native-candidate-a.json) / [B](resolver-ecs-benchmark-source-native-candidate-b.json) | `73eead1` | `734842,734981` | `4d4a5fd8… / 0d8bdec7…` | 5 report + 2 pair |

The four non-iterative pairs have daemon SHA-256
`669fa05d90b175243b8983f6085cb551d228c3779a49066151aa13c6edfa26b1`.
The iterative fixture-roots daemon SHA-256 is
`0ffc7d68a3dd5a2339a9dfc7e159ef77858c50ddd4c48249c1d5af8b6db6694a`,
and its independent peer SHA-256 is
`dac23f5754391bb6840457a2fc0203ebdc1f52ece26e4fb81db0c1d3508f0220`.
Full digests and source maps are in the JSON reports and
[offline verifier](../../tools/reference/verify_evidence.py). Raw packets,
build logs and failed attempts remain ignored under `.reference/`.

This rerun does not add direct Rust daemon cache metadata. Private-source disclosure and warm ECS differences, the original's separate `/24` Benchmarking-range cache tags versus Rust's shared unscoped answer, zero-cap policy, validated outbound routes and encrypted ECS routes still require individual review or additional observations. Q043 and S05 remain open; no deviation is approved by this freshness rerun.

### Upstream app subnet and prefetch design evidence

In [Technitium issue #1971](https://github.com/TechnitiumSoftware/DnsServer/issues/1971#issuecomment-4637939612), the maintainer explained that the Advanced Forwarding app cannot be combined with public ECS because the app also uses the DNS Cache client-subnet feature. This is an upstream app-specific limitation, consistent with the separate shadow-subnet observations above; it is not evidence that every Rust forwarding route collides. The original issue was closed after the reporter used a conditional forwarder, without a measured Rust comparison for that deployment.

[Issue #1614](https://github.com/TechnitiumSoftware/DnsServer/issues/1614#issuecomment-3682191225) separately records a maintainer-reproduced auto-prefetch path that resolved popular names directly while Advanced Forwarding's subnet-tagged client entries were not used for those answers. The maintainer later described an [untagged-entry mitigation for timer-based auto-prefetch](https://github.com/TechnitiumSoftware/DnsServer/issues/1614#issuecomment-3794572303) and noted [missing subnet and conditional-forwarder parameters in query-triggered prefetch](https://github.com/TechnitiumSoftware/DnsServer/issues/1614#issuecomment-3799292758). These are upstream design signals, not a pinned original capture or proof that the current Rust daemon has those defects.

The current native Rust [`Key`](../../crates/tdns-resolver/src/native.rs) includes route, generation, query, validation mode, outbound ECS and client-source prefix. [`Pool`](../../crates/tdns-resolver/src/pool.rs) starts query-triggered prefetch with that same key; its configured trigger defaults to zero in [`config.rs`](../../crates/tdns-resolver/src/config.rs). A focused [Rust regression](../../crates/tdns-resolver/src/native/ecs_tests.rs) at `a36a6f8` enabled prefetch, primed identical ECS questions in two client views with different peers and answers, and checked that each refresh kept its own peer and result. This bounds one two-view UDP scenario; background timer refresh, all app combinations, encrypted routes and deployment-specific leakage were not exercised. No compatibility deviation is approved by these upstream reports or this focused test.

### Validation-enabled UDP scope partition: candidate-only check

At source `c349a064ee85823b452b8c012b7fe1f61890c4d4`, the
[`S05-ECS-001` Rust regression](../../crates/tdns-resolver/src/native/ecs_tests.rs)
uses a synthetic loopback UDP peer with `validate=true` and `ecs=true`. Two
checking-disabled client queries in different IPv4 `/24` scopes received
distinct A answers and then reused their own entries. A checked query in the
first scope made a new peer request rather than using the checking-disabled
entry. The peer returned an unsigned A with one mismatched ECS echo; the
checked client received SERVFAIL, no A and no AD. The earlier
checking-disabled entry remained available. Each quiet-window observation
was bounded to 50 ms.

The checked SERVFAIL does not isolate ECS mismatch as its cause because the
synthetic answer also lacks DNSSEC proof. The separate
[`accepted_ecs` unit control](../../crates/tdns-resolver/src/backend.rs)
checks that mismatch directly. This candidate-only check establishes neither
cryptographic validation nor a matched original-server result, daemon cache
metadata, or the full native ECS matrix. Q043 and integrated S05/S06 acceptance
remain open.

The first attempt to strengthen the fixture failed with `one ECS expected`:
Hickory's `insert` appended a second ECS option. The corrected test removes
the original option before inserting the mismatched echo and asserts that
exactly one remains. This was a fixture error, not a measured daemon failure.
The corrected commands exited zero:

```sh
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 test --locked --offline -p tdns-resolver s05_ecs_001_validation_enabled_udp_route_isolates_cd_scopes -- --nocapture
cargo +1.99.1 test --locked --offline -p tdns-resolver --features fixture-roots s05_ecs_001_validation_enabled_udp_route_isolates_cd_scopes -- --nocapture
cargo +1.99.1 test --locked --offline -p tdns-resolver
cargo +1.99.1 clippy -p tdns-resolver --all-targets --locked --offline -- -D warnings
```

## Current direct-state extension for shorter sources

The [source-bound socket matrix](short-source-routes/README.md) repeats both
live shorter-source schedules at all 12 supported native route positions,
with actual IPv4/IPv6 bound clients and both validation settings. It preserves
the original selected-answer differences while recording actual native warm
answer identity, retained scopes and byte/index accounting. The direct-state
gap for those schedules is closed. The
[outside-client expiry matrix](expired-short-source/README.md) also checks
retained stale eligibility and exclusion during a held refresh across all
12 positions. The [covered-client expiry matrix](expired-inside-source/README.md)
adds actual stale selection with a refresh in flight and fresh global warm
selection afterward at all 12 positions. Original waits for fresh data;
Rust returns stale TTL 30 with EDE 3. IPv6 upstream sockets and compatibility
approval remain separate obligations; the static-view extension is linked below.

The [alternating-view extension](short-source-views/README.md) now covers live and expired
shorter-source reads across static views at all 12 supported native positions.
Other Q043 schedules and independent compatibility decisions remain open.

The [absent-peer-ECS extension](absent-peer-ecs-views/README.md) now verifies that separate reply
case across all 12 supported native positions, both client/ECS families and
validation settings with direct absence, private-state and refresh observations.
Independent decisions and broader Q043 obligations remain open.
