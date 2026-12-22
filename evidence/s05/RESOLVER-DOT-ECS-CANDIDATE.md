# Capped ECS over DNS-over-TLS

For `S05-ECS-001` / Q043, two pinned-original processes and two Rust daemon
processes each forwarded one cold lookup and served the warm lookup from
cache. They differed on the ECS source prefix in the cold client reply and
the DNSSEC OK (DO) bit on the upstream query. The harness revision was
`e432bb2`. [Original capture](resolver-ecs-capped-dot-reference.json) ·
[Rust replay](resolver-ecs-capped-dot-rust.json)

A UDP client at `127.0.0.31` asked for the same A record twice. It sent
explicit ECS addresses `198.51.100.77/32` and `198.51.100.99/32` through a
nonvalidating DoT forwarder with a /24 cap. The TLS peer observed SNI
`localhost` and returned `192.0.2.41`, TTL 60, with scope /24. Both clients
received that A and TTL. Both peers remained quiet for 100 ms after the warm
reply. [Synthetic inputs](resolver-ecs-capped-dot-inputs.json)

| Observation | Pinned Technitium | technitiumdns-rs |
| --- | --- | --- |
| Cold upstream ECS | 198.51.100.0/24, scope 0 | Same |
| Cold upstream DO | Clear | Set |
| Cold client ECS | 198.51.100.0/24, scope 24 | 198.51.100.77/32, scope 24 |
| Warm client ECS | 198.51.100.99/32, scope 24 | Same |
| Peer requests, cold then warm | 1, 0 | 1, 0 |

A direct original cache lookup with the warm client's ECS returned the A
with source /32 and scope /24. The Rust replay observed warm reuse through
the client and TLS peer. It did not enumerate internal Rust cache metadata.

Keep the Rust cold reply behavior in `S05-NATIVE-DOT-ECS`. RFC 7871 requires
the ECS family, source prefix length and address in a response to match the
corresponding query. The /24 controls what the forwarder discloses upstream.
The original client supplied /32. Independent review of the deviation and the
upstream DO difference remains open. [RFC 7871 §7.2](https://www.rfc-editor.org/rfc/rfc7871#section-7.2)

## Capped ECS over HTTP/2

Before `9f3b9e2`, the daemon exited before readiness with `native DNS-over-HTTPS
ECS is not yet verified`. Native HTTPS forwarders can now enable `ecs` with
the same prefix cap, response checks and scoped cache used by the DoT route.
Both transports reuse the parent route's TLS configuration for each capped
prefix. The default configuration still has ECS disabled.

Two pinned-original processes used the same DNS fixture over HTTP/2 POST
to `https://localhost/dns-query` on the synthetic peer's port. The cold and
warm client results, peer counts, upstream DO and direct warm cache lookup
matched the original DoT column above. Each run passed the HTTP observer
control and the comparator rejected five altered observations.
[Original HTTP/2 capture](resolver-ecs-capped-doh2-reference.json)

The Rust daemon regression checks both /32 clients, the actual /24 sent
upstream, the two returned client addresses and /24 scopes, A and TTL,
SNI, ALPN, HTTP authority, method, path and media types. It detects a
second request on the original HTTP/2 connection and watches the listener
for 100 ms for a new connection. The same schedule passed with required
hybrid TLS and with classical TLS under the default policy. Required mode
rejected a classical-only peer, a trusted wrong-name certificate and an
untrusted certificate before an application query. These are nonvalidating
IPv4 forwarding trials. The signed IPv4 comparison below uses the default TLS policy.
[Daemon regression](../../crates/tdnsd/tests/resolver_tls_policy.rs)

At `9f3b9e2`, the locked workspace passed 957 tests with 14 ignored.
The DNSCrypt-enabled resolver suite passed 176 tests, strict workspace
Clippy passed and the offline verifier passed 257 tests. The original
unsolicited-ECS HTTP/2 capture reproduced its frozen report byte for byte
after one attempt timed out during reference web server startup. The
capped DoT and concurrent fallback original replays retained their earlier
outcomes. On the same Rust runtime the [42 algorithm workloads](pq-dnssec-algorithms-9f3b9e2.json)
and [55 policy scenarios](pq-dnssec-policy-9f3b9e2.json) passed twice each.
Those policy scenarios use DoT for their encrypted routes.

Reproduce the original and Rust HTTP/2 cases with
`bash tools/reference/capture_resolver_reply.sh --ecs-capped-doh2` and
`cargo +1.99.1 test --locked --offline -p tdnsd --test resolver_tls_policy`.

## Signed IPv4 ECS over HTTP/2

Two loopback-only captures replayed the six frozen S05-ECS-001 client queries
on each implementation with a valid Ed25519 A RRset and with its altered
signature. All 48 client replies and the ordered peer observations matched
each implementation’s reviewed UDP fixture on the compared fields. A separate
authenticated HTTP/2 read of each peer’s DNSKEY and signed A bound the client
RRSIG bytes to the fixture. The capture verified Ed25519 validity for the
valid fixture and rejection for the altered one. This case covers algorithm 15.
[Paired record](resolver-validation-ecs-doh2.json)

| Observation | Pinned original | Rust daemon |
| --- | --- | --- |
| Cumulative peer requests after cold/warm CD on two subnets, then cold/warm checking on the first | 8, 8, 9, 9, 9, 9 | 1, 1, 2, 2, 10, 10 |
| Valid signed reply with CD set | AD set | AD clear |
| Checked replies, including the warm repeat | Valid A with AD, altered signature yields SERVFAIL | Same |
| A and validation metadata queries | A carried capped /24 ECS, DNSKEY and DS carried no ECS | Same |
| Client ECS response | Cold CD returned /24, other reads returned the client /32 | All reads returned the client /32 |

The original runner also queried its cache directly. This initial Rust replay
inferred warm reuse from client replies and unchanged peer counts. The
[disposable observer](#selected-rust-cache-entries-over-http2) later measured
the selected entries. Reproduce the wire replay with `bash tools/reference/capture_signed_doh_ecs.sh`
after reference bootstrap, with curl HTTP/2 and Python cryptography 43.0.0.
The offline check reconstructs the observation digests from the committed
fixtures and needs only the Python standard library and Git.

## Signed IPv6 ECS over HTTP/2

At `b8f2a51`, the pinned server and Rust each received six /128 client
queries over IPv4 loopback with two disjoint IPv6 /56 subnets in EDNS.
Within each subnet the cold and warm hosts belonged to different /64s.
Both peers received only the capped /56 on A requests and no ECS on DS or
DNSKEY requests. All warm reads stayed within the previous peer count.
The pinned server echoed the capped /56 to the cold CD client in each
subnet. Rust returned the original /128 on every client reply. Both
returned scope 56. Direct original cache lookups reported source 128 and
scope 56, including warm queries from the second /64.

Both resolvers authenticated checked valid A records and returned SERVFAIL
for the altered checked signature. The CD behavior and cumulative peer
counts matched the IPv4 table. Two full captures per family covered 96
client replies across 16 resolver processes. All trials used Ed25519
and HTTP/2 over IPv4 loopback. The later [upstream family matrix](#signed-ecs-across-upstream-address-families) adds IPv6 sockets.

Reproduce with `bash tools/reference/capture_signed_doh_ecs.sh --ipv6`.
Omit `--ipv6` to run the IPv4 control. [IPv6 inputs](resolver-validation-ecs-v6-inputs.json) ·
[IPv6 capture](resolver-validation-ecs-doh2-v6-b8f2a51.json) ·
[IPv4 control](resolver-validation-ecs-doh2-v4-b8f2a51.json)

The `023c40b` named-anchor correction reproduced both signed schedules and
their peer counts on [IPv4 ECS](resolver-validation-ecs-doh2-v4-023c40b.json)
and [IPv6 ECS](resolver-validation-ecs-doh2-v6-023c40b.json). The paired
[capped DoT replay](resolver-ecs-capped-dot-rust-023c40b.json) also retained
the original client and upstream differences.

## Selected Rust cache entries over HTTP/2

At `e763487` a disposable Rust build matched each returned answer to the
same in-memory object in the ECS scope index. Across two runs per family,
48 lookups selected a covering /24 or /56. Each cold lookup populated
an entry and each warm lookup returned the stored answer. All replies and
ordered peer observations matched the corresponding stock runs.
[IPv4 observer](resolver-validation-ecs-doh2-cache-v4-e763487.json) ·
[IPv4 stock](resolver-validation-ecs-doh2-stock-v4-e763487.json) ·
[IPv6 observer](resolver-validation-ecs-doh2-cache-v6-e763487.json) ·
[IPv6 stock](resolver-validation-ecs-doh2-stock-v6-e763487.json)

| Selected entry | Proof on A and RRSIG | Stored TTL | Stale eligible |
| --- | --- | ---: | --- |
| Checking disabled, either signature | Indeterminate | 60 s | No |
| Checked, valid signature | Secure | 60 s | Yes |
| Checked, altered signature | Indeterminate, with a diagnostic rendered as SERVFAIL | 5 s | No |

All entries were fresh with no retry set. The altered-signature diagnostic
occupied a separate checked key. The observer counted zero entries in the
failure map and zero outstanding flights at each read. These observations
cover Ed25519 over IPv4 loopback. Independent review remains open.

To reproduce, run `bash tools/reference/capture_signed_doh_ecs.sh`, then pass
the printed stock report to the same script with `--observe-cache STOCK_RECORD`.
For IPv6 ECS, put `--ipv6` first on both commands. Use the same checkout for
both builds so that the reference runner and peer have matching digests.

Runtime `72ac421` reproduced the signed HTTP/2 stock outcomes and all 48
selected cache entries across the two client address families. Both families
used IPv4 transport. [IPv4 observer](resolver-validation-ecs-doh2-cache-v4-72ac421.json) · [IPv6 observer](resolver-validation-ecs-doh2-cache-v6-72ac421.json)

## Signed ECS across upstream address families

At `32ebddc`, two isolated captures per combination compared the pinned Technitium server and Rust. Each stock capture used four fresh resolver/peer pairs, covering valid and altered Ed25519 signatures with six client queries per pair. All 192 stock replies and the ordered peer queries matched their respective fixture expectations. Clients contacted the resolver on IPv4 loopback in every trial.

| Upstream HTTP/2 socket | Client ECS option | Evidence |
| --- | --- | --- |
| IPv4 | IPv4 | [Stock](resolver-validation-ecs-doh2-ip4-ecs4-stock-32ebddc.json) · [Cache observer](resolver-validation-ecs-doh2-ip4-ecs4-cache-32ebddc.json) |
| IPv4 | IPv6 | [Stock](resolver-validation-ecs-doh2-ip4-ecs6-stock-32ebddc.json) · [Cache observer](resolver-validation-ecs-doh2-ip4-ecs6-cache-32ebddc.json) |
| IPv6 | IPv4 | [Stock](resolver-validation-ecs-doh2-ip6-ecs4-stock-32ebddc.json) · [Cache observer](resolver-validation-ecs-doh2-ip6-ecs4-cache-32ebddc.json) |
| IPv6 | IPv6 | [Stock](resolver-validation-ecs-doh2-ip6-ecs6-stock-32ebddc.json) · [Cache observer](resolver-validation-ecs-doh2-ip6-ecs6-cache-32ebddc.json) |

The IPv6 peer listened on `[::1]:8854`. Its accepted sockets showed source `::1` for the pinned server and the configured `2001:db8::22` for Rust. On both transports the peer negotiated HTTP/2 with the expected SNI, received /24 or /56 on A queries, and received no ECS on DS or DNSKEY queries. Checked valid data returned AD. Checked altered data returned SERVFAIL with AD clear. Warm reads added zero peer queries. The pinned server echoed the capped prefix on the cold CD reads and set AD for valid CD data. Rust echoed the client host prefix and cleared AD on CD reads.

The instrumented Rust build matched the stock outcomes and reported 96 selected cache entries. Covering cache hits, checked and CD isolation, TTL, proof and diagnostic state matched the earlier IPv4 schedule. The fixture used one view and Ed25519. A subsequent [algorithm-18 BIND replay](PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#algorithm-18-with-ecs-and-two-policy-views) covers two views on one daemon. The [MTL-NSD DoT replay](PQ-DNSSEC-MTL-CANDIDATE.md#native-dot-with-a-signed-parent-and-ecs) covers algorithm 19 with ECS in one strict view. Independent deviation review remains open.

To reproduce the last row, run `bash tools/reference/capture_signed_doh_ecs.sh --ipv6 --ipv6-transport`. Pass the printed stock path to the same command with `--observe-cache STOCK_RECORD`. Omit `--ipv6` for IPv4 ECS or `--ipv6-transport` for an IPv4 upstream.

## Signed overlapping scopes across two views

For Q043 (`S05-ECS-001`), stock and instrumented Rust 1.99.1 daemons at
`58c9b2c` forwarded signed answers over IPv6 DoT. Each view received
distinct Ed25519-signed A records for its narrow and broad scopes. The
controlled peer held both initial leaf requests, then released them in
the requested order. This populated a live overlap even when the broad
response arrived first. The replay repeated both insertion orders and both
ECS families twice on each build. [Source-bound record](resolver-signed-ecs-overlap-58c9b2c.json)

| Phase | Client and cache observation |
|---|---|
| Prime | Each view admitted its own narrow and broad records. The IPv4 scopes were /25 and /24. The IPv6 scopes were /57 and /56. |
| Both entries live | A lower-half client received its view's narrow record and matching ECS scope, whichever record arrived first. |
| After the narrow TTL expired | The same client received its view's broad record with AD and the broader ECS scope. The observer saw removal of the expired narrow entry and retained the live broad entries. |

All 128 replies had AD and passed an independent signature check. None of the
64 overlap or expiry reads reached the peer. The instrumented trials checked
the returned object, route, scope, entry count and in-flight work. The strict
view used a classical-only delegation in this schedule. All trials observed
16 cold upstream queries from the ordinary view and 32 from the strict view,
including two leaf queries per view. The extra queries were DS and DNSKEY
lookups. These counts apply to the two simultaneously admitted ECS scopes.
The [BIND scope-zero
replay](PQ-DNSSEC-BIND-LIVE-PARENT-DS-B603670.md#cache-entries-selected-by-the-two-views)
covers validation outcomes that differ between the ordinary and strict views.

The fixture uses new synthetic chains with dnspython 2.9.2. The paired
[original Technitium overlap observations](ECS-CACHE-REVIEW.md) exercise
different unsigned schedules. See the [encrypted follow-up](#signed-doh-overlap-and-exact-source-fallback)
for DoH overlap and signed exact-source selection.

```sh
RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/reference/replay_signed_ecs_overlap.py
python3 -B tools/reference/verify_evidence.py
```

Run the live command from a clean checkout in a virtual environment with
`dnspython[dnssec]==2.9.2`, OpenSSL and Linux user/network namespaces. It
builds the fixture-enabled daemon twice in a disposable worktree and
outputs normalized JSON.

### Signed DoH overlap and exact-source fallback

At `84b98c6`, the same held-query schedule ran over IPv6 DoH using
HTTP/2. The peer verified ALPN, accepted DNS POSTs to `/dns-query` and
recorded the outbound source and ECS option on every DNS request. The
stock and instrumented daemons selected the narrower answer while both
scopes were live and switched to the broader answer after expiry in both
views, address families and insertion orders.

The additional exact-source schedule first cached a response whose
reported scope exceeded the client's source length. A repeat at that
length reused it. A shorter source and a source that reached the configured
cap each caused a peer request. When the capped request installed a covering
entry, a query at the original source length selected the covering entry
while the exact-source entry remained live.

| Schedule | Isolated runs | Checked replies | Selected cache entries |
|---|---:|---:|---:|
| [DoH overlap and expiry](resolver-signed-ecs-doh-overlap-84b98c6.json) | 16 | 128 | 64 |
| [DoH exact-source selection](resolver-signed-ecs-doh-exact-84b98c6.json) | 8 | 80 | 40 |
| [DoT exact-source selection](resolver-signed-ecs-dot-exact-84b98c6.json) | 8 | 80 | 40 |

All 288 replies carried AD and passed an independent signature check. None
of the 128 warm and post-expiry reads sent an upstream query. The two
source-length controls in each view were /23 and a client host capped at
/25 for IPv4, and /55 and a client host capped at /57 for IPv6. The
original source lengths were /24 and /56. The [pinned Technitium comparison](#pinned-technitium-signed-scope-comparison)
repeats these schedules with DNSSEC validation.

To repeat the live DoH run, install `h2==4.3.0` in the same disposable
environment as dnspython and use the commands below. The DoT schedule
uses the standard-library TLS peer. The normal offline verifier uses the
normalized records and needs neither signing library.

```sh
python3 -B tools/reference/replay_signed_ecs_overlap.py --transport doh --schedule overlap
python3 -B tools/reference/replay_signed_ecs_overlap.py --transport doh --schedule exact
python3 -B tools/reference/replay_signed_ecs_overlap.py --transport dot --schedule exact
```

### Pinned Technitium signed scope comparison

The [pinned Technitium capture](resolver-original-signed-ecs-5de1604.json)
ran 24 trials, with two repetitions per transport, ECS family and insertion
order where applicable. It checked 208 signed replies in 48 original processes. Each
schedule used a separate validating Technitium process for each source
partition and a generated Ed25519 chain shared by the two processes. The
Rust schedule used two policy views on one daemon. The pinned capture
configured the case's minimum cache TTL to zero and recorded cache state
after each client read.

| Schedule | Pinned Technitium | Rust candidate |
|---|---|---|
| Cold overlap priming | Installed both scopes on each source partition and echoed the capped ECS source. | Installed both scopes on each route and echoed the client host source. |
| Both scopes live | Selected the broader authenticated answer in both insertion orders. | Selected the narrower authenticated answer in both insertion orders. |
| Narrow TTL expired | Served the broader answer without peer work. The observer still listed the narrow record as expired with a stale TTL of 30 seconds. | Served the broader answer without peer work. The observer saw removal of the expired narrow entry. |
| Equal and shorter exact source | Reused the same-source answer and echoed its storage prefix as the warm scope. The shorter query reached the peer. | Reused the same-source answer and preserved its reported upstream scope. The shorter query reached the peer. |
| Longer source after the shorter prime | Reused the shorter source's retained exact entry without peer work. The covering entry was never fetched. | Sent the capped query to the peer, installed the covering entry and preferred it on the subsequent equal-source read. |

Both resolvers returned AD on the matched client schedules. The pinned
peer used a synthetic IPv6 address assigned to the isolated loopback
interface so the server applied its configured source binding. The
trace verifies DoT or HTTP/2 POST, upstream RD, CD and DO, the source
partition, and the absence of ECS on the trust-chain queries. The pinned
observations confirm the signed scope differences behind the existing
longest-prefix, exact-source and cold ECS echo deviations. Individual
compatibility approval and compiled decision coverage remain open.

```sh
REFERENCE_PYTHON="$VENV/bin/python" bash tools/reference/capture_original_signed_ecs.sh "$CAPTURE_DIRECTORY"
python3 -B tools/reference/verify_evidence.py
```

Use the pinned reference binaries from the S00 build and the same
dnspython and HTTP/2 fixture environment as the Rust replay. The live
wrapper builds its control runner with .NET SDK 10.0.405. The runner checks
the four loaded assembly digests before each pinned resolver starts.

On the shared overlap schedule, each pinned process used nine cold peer
queries: two A and seven DS or DNSKEY requests. Rust used 16 in the ordinary
view and 32 in the strict view, with two A queries in each. The independent
pinned processes and the Rust views performed separate validation work.
These counts give a baseline for comparing the cost of trust-chain lookup
and reuse while preserving the recorded scope and DNSSEC outcomes.

The [source-bound matrix at `3db1b1a`](RESOLVER-SIGNED-ECS-3DB1B1A.md) repeated both encrypted transports and both schedules, including the pinned-original comparison. The new exact-source trial observed 24 cold peer queries in each Rust view.

## Reproduction

Run the original capture first. Its printed directory contains the normalized
`comparison.json`. The comparator checks both loaded assembly sets and
rejects five changed observations covering SNI, peer count, cached scope,
warm client ECS and the upstream prefix. The pre-existing unsolicited-ECS
TCP and DoT captures also reproduced their frozen reports byte for byte.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-capped-dot
cargo +1.99.1 build --locked --offline -p tdnsd
TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net) \
  unshare --user --map-root-user --net -- python3 -B tools/reference/replay_capped_dot_ecs.py \
  target/debug/tdnsd evidence/s05/resolver-ecs-capped-dot-reference.json
cargo +1.99.1 test --locked --offline -p tdnsd --test resolver_encrypted_ecs
python3 -B tools/reference/verify_evidence.py
```
