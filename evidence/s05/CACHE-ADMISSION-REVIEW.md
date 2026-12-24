# S05 explicit-peer cache admission review

`S05-CACHE-ADMISSION-001` compares the explicit-peer answer cache against a
controlled pinned Technitium server. It does not close Q025, Q043 or the
reopened integrated S05 gate.

## Reproduction and correction

On `dev` at `97fa2cb`, the focused `tdns-cache` test was changed to require a
fifth live view answer to enter a four-entry cache. The first run failed at
`cache.insert(key(5), ...)`: the previous code rejected every new live answer
until an entry expired. The earlier test required that rejection.

The cache now retains one insertion-order index and two deadline indexes per
entry. At capacity, the resolver first reclaims eligible stale entries. The
cache then evicts the oldest retained entry until the new answer fits. An
answer larger than the
entire byte budget leaves existing entries intact. Expiry and reclamation pop
due entries from their indexes instead of scanning the whole map. Replacement,
scope invalidation and key removal update every index and byte counter.
Shared `Arc` keys avoid copying a DNS question into each index. The standard
library `HashMap` keeps its randomized hasher. The cache's byte budget includes
estimated index metadata, but remains an estimate rather than process RSS.

The unit regressions check live-view eviction, byte-pressure eviction,
oversized rejection, replacement, overlap invalidation, stale reclamation,
accounting and ECS precedence. The loopback resolver test checks that a warm
answer requires no peer request, a different cold name is admitted at a
one-entry limit, and the evicted name reaches the peer again.

The first workspace run failed the existing
`stale_multi_target_route_and_peer_share_one_cache_entry_limit` test at its
final warm lookup with `ClientWaitTimedOut`. Its previous assertion required
the old route answer to remain cached after a newer direct-peer answer was
published at a one-entry limit. The corrected test now observes both route
peer requests after that eviction, supplies a controlled replacement answer,
and checks that a following route lookup is warm. The focused rerun passed.

## Verification

All commands use Rust 1.99.1 and the locked offline dependency graph.

```sh
cargo +1.99.1 test --locked --offline -p tdns-cache
cargo +1.99.1 test --locked --offline -p tdns-resolver --test cache_admission
cargo +1.99.1 test --locked --offline -p tdns-resolver --test multi_target stale_multi_target_route_and_peer_share_one_cache_entry_limit
cargo +1.99.1 clippy --locked --offline -p tdns-cache --all-targets -- -D warnings
cargo +1.99.1 clippy --locked --offline -p tdns-resolver --all-targets -- -D warnings
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 build --workspace --locked --offline
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 test --workspace --locked --offline --features tdnsd/dnscrypt
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 clippy --workspace --all-targets --locked --offline --features tdnsd/dnscrypt -- -D warnings
python3 tools/check_api_plan.py
```

The corrected cache suite passed 20 tests. The loopback admission test passed
with peer request counts `1, 1, 2, 2, 3` and one retained cache entry after
each query. Both focused Clippy runs passed. These checks do not establish
dedicated-host throughput, memory RSS, or a pinned-reference eviction policy.
The first corrected full default workspace run passed 448 tests, with 11
existing ignored specialist probes. The DNSCrypt-enabled workspace passed
453 tests with the same 11 ignored probes. The locked MSRV build, workspace
Clippy in both configurations, formatting and the API plan checker passed.
Those full suites ran before a final defensive check that prevents an internal
deadline-index mismatch from looping under the cache lock. After that check,
the 20 cache tests, 11 focused resolver integration tests, optional-feature
workspace Clippy and formatting passed.
The API checker reported 287 consistent pairs and skipped the optional client
source and upstream server comparisons because neither path was supplied.
`Cargo.lock` SHA-256 was
`42fa1617fdf39de9dce0ec4eff29f54535db93602b05568b77bdb8389082c5d5`.

## Pinned full-live-cache comparison

The [five-query input](resolver-cache-admission-inputs.json) sets the original
`CacheZoneManager.MaximumEntries` to one, then asks `a`, warm `a`, `b`, warm
`b`, and `a` again through ordinary client and controlled UDP peer sockets.
The [normalized reference](resolver-cache-admission-reference.json) records
peer counts `[1, 0, 1, 0, 0]` and retained live-entry counts
`[1, 1, 2, 2, 2]`. Both A entries remain live at TTL 120 after `b` is
admitted, so the final `a` is a measured cache hit. The positive peer
observer and 50 ms quiet windows support each zero. The pinned
`CacheZoneManager.RemoveExpiredRecords` applies its maximum during scheduled
maintenance; this short capture measures admission before that maintenance,
not the eventual eviction order.

Two isolated pairs of original .NET 10 processes (`2911247`/`2911299` and
`2911758`/`2911809`) produced byte-identical normalized reports, SHA-256
`0a3cef5bf6fdf476c78f762741335e22d5f3cdfa8f85069f4450f223fead765f`.
The comparator checks exact client and peer DNS packets, the two retained
records, loaded assembly SHA-256, source endpoints, distinct processes and
eight negative controls. The first pair was captured before the comparator
existed; its raw files remain ignored under `.reference/` and passed the
completed comparator. An earlier build attempt failed because the new
development-only runner omitted `System.Net.Sockets`; the compiler log is
retained under ignored `.reference/` and the corrected runner captured both
pairs.

The [matched Rust daemon regression](../../crates/tdnsd/tests/forwarding_config.rs)
uses the original client query bytes and a controlled peer with the same A
answers and TTL. With `--forwarder-cache-entries 1`, peer counts are
`[1, 0, 1, 0, 1]`: Rust admits `b` by evicting live `a` and must fetch `a`
again. The last client answer is the same address, but the upstream work and
retained state differ. The one-entry daemon limit is explicit and bounded;
its default remains 4096. The prior focused Rust test initially failed due to
a fixture assertion that assigned the `a` answer to warm `b`. The observed
`192.0.2.2` was correct; the assertion was fixed and the failed observation
is retained under ignored `.reference/cache-admission-failure.txt`.

```sh
bash tools/reference/capture_resolver_reply.sh --cache-admission
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_cache_admission_001_daemon_evicts_oldest_live_peer_answer -- --exact
python3 -B tools/reference/verify_evidence.py
```

This establishes an intentional `S05-CACHE-LIVE-EVICTION` difference at the
one-entry limit. The maintenance-phase follow-up below measures when the
original later removes a live entry. Independent review, candidate byte-budget
integration and dedicated-host cold-churn/warm-hit performance evidence
remain open before integrated S05 acceptance.

## Pinned maintenance-phase follow-up

`S05-CACHE-MAINTENANCE-001` uses the same two synthetic A names and an explicit
`MaximumEntries=1`. The [input](resolver-cache-maintenance-inputs.json) waits
1,600 ms after the second `a` query, then asks `b` twice. It calls the pinned
[`CacheZoneManager.RemoveExpiredRecords()`](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L691) after the fourth query, the same
public method used by its periodic maintenance timer, then asks warm `b` and
`a` again. The pause makes `a` older than the one-second least-used cutoff;
the 120-second answers remain live. This is a controlled maintenance call,
not an observation of when the original server's timer fires in production.

The [normalized original report](resolver-cache-maintenance-reference.json)
records peer counts `[1, 0, 1, 0, 0, 1]` and retained-entry counts
`[1, 1, 2, 2, 1, 2]`. Maintenance removed the older live `a` and retained
`b`; warm `b` sent zero peer requests, while the subsequent `a` query sent
one. Two independent pairs of isolated .NET 10 processes (`2978613`/`2978685`
and `2978959`/`2979011`) produced byte-identical normalized reports, SHA-256
`1d719add7b33dbcf63c16b0d505396b51a3e29c3625327d2951c441f7ea7f5bc`.
The comparator checks client and peer packets, retained state, loaded assembly
digests and distinct processes, and rejects seven mutations. Only the aged
live `a` TTL is bounded at 117–119 seconds and normalized to 118 after
validation. The first comparator attempt expected the original retained TTL
to remain 120; both raw runs showed 118 and the failed attempt remains under
ignored `.reference/`. A fresh run of the earlier admission capture still
matched its frozen SHA-256 `0a3cef5bf6fdf476c78f762741335e22d5f3cdfa8f85069f4450f223fead765f`.

The [Rust daemon regression](../../crates/tdnsd/tests/forwarding_config.rs)
replays the frozen six client query packets and controlled peer answers with
the same age gap and one-entry limit. It observes the same client A answers
and peer counts `[1, 0, 1, 0, 0, 1]`. Rust evicts live `a` when `b` is
admitted, whereas the original keeps both until maintenance. Their
post-maintenance external behavior agrees for this schedule; the earlier
admission-phase state difference remains an intentional deviation. The Rust
test does not expose daemon cache occupancy.

```sh
bash tools/reference/capture_resolver_reply.sh --cache-maintenance
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_cache_
python3 -B tools/reference/verify_evidence.py
```

### Byte-budget boundary

The pinned [cache manager](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs#L1242)
has `MaximumEntries` and `TotalEntries`; its
[settings API](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/WebServiceSettingsApi.cs#L323)
exposes an entry count and TTL limits for this cache, with no corresponding
byte-budget setting on this path. A matched byte-limit setting comparison is
therefore unavailable in the pinned original. Rust's byte budget is a
candidate-only capacity rule. The
[`tdns-cache` byte-pressure regression](../../crates/tdns-cache/src/lib.rs)
checks that enough old entries are evicted to admit a fitting answer and that
an oversized answer leaves the cache intact. It does not measure process RSS
or prove the daemon's estimated charge matches actual retained memory.

Production-path byte accounting, dedicated-host memory and cold-churn/warm-hit
performance evidence, independent deviation review and a current integrated
candidate rerun remain open before S05/S06 acceptance.

## Successful refresh that cannot be retained

`S05-CACHE-ADMISSION-002` guards a different capacity boundary in the
project-owned resolver. A valid successful answer can exceed the configured
cache byte budget, or have TTL zero. [RFC 8767 §4](https://www.rfc-editor.org/rfc/rfc8767.html#section-4)
requires a successful authoritative NoError or NXDOMAIN answer to refresh
prior data; [§7](https://www.rfc-editor.org/rfc/rfc8767.html#section-7)
prohibits caching TTL-zero data. The pinned server has no comparable byte
budget on this cache path, so this case is a Rust-only correctness rule, not
a compatibility match or an approved deviation.

The first native-pool hypothesis expected an old positive answer to survive
an oversized or zero-TTL successful refresh. It failed because
[`State::publish`](../../crates/tdns-resolver/src/pool.rs) removed the old key.
That hypothesis was rejected after checking the RFC; its failed observation
remains under ignored `.reference/native-cache-refresh-failure.log`. The
[corrected native regression](../../crates/tdns-resolver/src/pool/tests.rs)
requires invalidation and checks that the eviction order and byte counter
return to zero in both cases. The native production code did not change.

The [explicit-peer loopback regression](../../crates/tdns-resolver/tests/negative_cache.rs)
exposed a real difference. A small authoritative A answer with TTL one fit a
1,300-byte test budget. After it became stale, a larger authoritative,
SOA-backed NXDOMAIN was a valid client reply but could not be admitted. The
previous code left the old A entry in the cache (observed count one); the
failed run is retained under ignored
`.reference/oversize-negative-refresh-failure.log`. A separate large-budget
resolver cached the same NXDOMAIN, proving that the packet passed the
negative-cache admission rules. The corrected
[`PeerForwarder`](../../crates/tdns-resolver/src/lib.rs) invalidates the
affected cache scope when insertion fails. The focused replay now returns
NXDOMAIN with zero retained entries; the next read reaches the peer and
returns a third A address. Scope-aware invalidation reuses the
same overlap rule as definitive uncacheable answers, so disjoint ECS scopes
remain eligible. The [existing scoped-cache tests](../../crates/tdns-cache/src/lib.rs)
check that overlap rule; a separate daemon-level ECS refresh matrix remains
part of Q043.

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver --lib s05_cache_admission_002
cargo +1.99.1 test --locked --offline -p tdns-resolver --test negative_cache s05_cache_admission_002
```

The first attempted extra ECS-budget probe retained only one of two positive
scopes under its small byte limit, so it did not test scoped invalidation and
was removed. Do not count it as a pass or as Q043 evidence. The
[integration rerun at `186d823`](INTEGRATION-2026-12-18-186D823.md)
passed before the TTL-zero follow-up; independent review of any related
compatibility differences remains open.

A follow-up `S05-CACHE-ADMISSION-002` loopback control used a TTL-one A answer
as the stale generation, then returned a definitive TTL-zero A answer. The
client received the new address with TTL zero, the resolver retained zero
entries, and the next read reached the controlled peer for a third address.
The focused test filter passed both admission-002 cases. This guards the
separate `ttl = None` invalidation branch after the scope helper was shared.

A further explicit-peer UDP control primes two disjoint `/24` ECS scopes for
the same question. The first has TTL one and becomes stale; the second remains
live at TTL 60. A TTL-zero success for the first scope returns the new A with
TTL zero and removes only that stale scope. The other address remains a warm
answer without another peer packet in a 100 ms observation window; a later
query for the first scope reaches the peer and restores two entries. This
checks the production scope-invalidation path with real wire ECS, not just the
cache helper. The [later pinned two-scope capture](#pinned-disjoint-ecs-ttl-zero-refresh)
uses the same client ECS prefixes and answers. Q043 and independent review
remain open.

The focused `negative_cache` suite passed all five tests on Rust 1.99.1;
locked offline default and DNSCrypt-enabled workspace suites, strict Clippy
in both configurations, formatting, the 206-test offline evidence verifier
and the 287-pair API plan checker passed.

## Pinned TTL-zero stale refresh

The [frozen input](resolver-stale-zero-ttl-inputs.json) primes a TTL-one A
answer, waits for stale eligibility, then supplies a different authoritative
A answer with TTL zero. A third answer is available at the same controlled
UDP peer for the next client request. The [development-only runner](../../tools/reference/ResolverReply/ResolverStale.cs)
uses the original server's cache manager and ordinary client/forwarder
sockets. It records exact input and output packets in ignored raw files,
normalizes typed observations for Git, checks the three loaded assembly
digests against S00, and checks a 100 ms quiet window after the final answer.

Three isolated pairs of .NET 10 processes (`3039780`/`3039831`,
`3040008`/`3040087` and `3054452`/`3054597`) produced byte-identical
[normalized reports](resolver-stale-zero-ttl-reference.json), SHA-256
`6a68ceed2afab8d2bf360e5ac6e80a0d689fd8c507690dca3bd34c0ef37e8c68`.
The comparator rejected nine changes to client answers, next peer work,
retained stale state, peer refresh, loaded assembly digest, elapsed-time
bound, release order and process independence. The first attempt to add the
release-order control failed because its expected diagnostic text did not
match the actual rejection; the control was corrected and all three pairs
reprocessed successfully. An earlier pair (`3038106`/`3038157`) captured the same typed
outcomes before the comparator file existed; that script exited 2 and its
raw observations remain ignored under `.reference/resolver-stale-zero-ttl-runs/`.
The established `--stale` mode was rerun after the reference-runner change:
eight scenarios and four controls passed, and its regenerated normalized
report was byte-identical to the committed `resolver-stale-reference.json`
(SHA-256 `2e1afe25d93c28bd298d633574c58c41cd991dfc662ad9d2cb45d89cf6123362`).

The pinned server returned the new `192.0.2.2` to the waiting client with
TTL **30**, despite its peer response carrying TTL **0**. Its fresh cache
query returned no entry, but its stale cache query exposed the new address
with original TTL zero and an internal stale TTL of 30. The next client read
sent one new peer query and received `192.0.2.3` with TTL 60. The [Rust
regression](../../crates/tdns-resolver/tests/negative_cache.rs) replays the
frozen name, IDs, answer addresses, TTLs and stale settings through the
explicit-peer path. It returns `192.0.2.2` with TTL **0**, retains no entry,
then reaches the peer for `192.0.2.3`. Its loopback client address is
`127.0.0.30`, whereas the original runner uses `127.0.0.1`; neither query
carries ECS. The client TTL and internal retained-state differences are
tracked as `S05-STALE-ZERO-TTL`, pending independent review. The common next
peer request is a measured match, not proof of cache-state parity.

The [matched native daemon capture](resolver-stale-zero-ttl-daemon-candidate-a.json)
and [independent repeat](resolver-stale-zero-ttl-daemon-candidate-b.json)
use the frozen name, client IDs, addresses, TTLs and timers on the
`--resolver-config/udp` path. Two fresh loopback-only namespaces at committed
source `c5a54813590aec0c83635b9e93c6d1dbbe707a7f` used daemon processes
`3970828` and `3970925`. A clean-target, locked, offline Rust 1.99.1 build
produced SHA-256
`9adf4b988fc9dee99b52a7e5b225a264b37a815cf320d7ff8f58080cb5306b74`,
unchanged across both runs. Both returned the new `192.0.2.2` with TTL **0**
before the 600 ms stale wait, then made one new peer request and returned
`192.0.2.3` with TTL 60. Three peer requests total and zero in the final
100 ms quiet window match the original. The daemon probe did not inspect
Rust's cache internals; the resolver regression separately asserts no
retained entry after the TTL-zero refresh. The historical comparator rejected
five deliberate candidate mutations, including a changed first TTL, missing
next peer request, changed peer TTL and altered source digest. It required
distinct daemon PIDs, but did not deliberately mutate one PID; the current
pair below adds that negative control.

The [current-source first report](resolver-stale-zero-ttl-daemon-current-a.json)
and [independent repeat](resolver-stale-zero-ttl-daemon-current-b.json) use
committed source `f8901a267d31b5fc065a9ce611231cf9f5087f5d` and the
same clean-built daemon SHA-256
`1830f9591bbc414b4ca6d007cd22260684d1e24854561093ccd5402a4a6786de`
in fresh loopback-only namespaces. Distinct daemon PIDs were `289677` and
`289792`; report SHA-256 digests were
`03018c387edda6c65d26810618046e44cf15ffe87f01e4f5f973012056f3fa4e`
and `5620793d1310317e7180cbb362229c4f8ccef0978d38b10e01cd314be1a504a4`.
The build used locked offline Rust 1.99.1 with `CARGO_PROFILE_DEV_DEBUG=0`
and `CARGO_INCREMENTAL=0` in a fresh ignored target directory. Both current
runs repeated the new `192.0.2.2` with TTL **0**, next `192.0.2.3` with TTL
60, three total peer requests and one next-read request. The paired offline
comparator validated source blobs, original fixture digests, typed client and
peer observations, and six controls, including a deliberate reused-PID
mutation. It still cannot observe Rust's direct daemon cache metadata.
The preceding source-bound pair is preserved as the
[first pre-EDE-policy report](resolver-stale-zero-ttl-daemon-pre-ede-policy-a.json)
and [independent repeat](resolver-stale-zero-ttl-daemon-pre-ede-policy-b.json).
The immediately preceding [first report](resolver-stale-zero-ttl-daemon-current-pre-positive-ede-a.json)
and [repeat](resolver-stale-zero-ttl-daemon-current-pre-positive-ede-b.json)
at `0124c25` also agree.
The earlier [pre-UDP pair](resolver-stale-zero-ttl-daemon-pre-udp-a.json)
and [repeat](resolver-stale-zero-ttl-daemon-pre-udp-b.json) also remain.

The first clean-build pair in ignored
`.reference/native-stale-zero-ttl-runs/capture.BPYhpa/` failed its pair
comparison because unrelated Git commits advanced `HEAD` between the two
processes, although their source-file digests, executable digest and DNS
results agreed. The harness now pins one source commit before the build and
checks both processes against its committed blobs. The failed pair remains
ignored as a harness regression observation; it is not counted as a DNS
result or as independent proof.

[RFC 8767 §4](https://www.rfc-editor.org/rfc/rfc8767.html#section-4)
defines a zero TTL as usable only for the current transaction and says it
should not be cached. It requires a successful authoritative NoError answer
to refresh prior data. Rust preserves the received zero TTL on the client
reply and invalidates the old stale generation. This standards-oriented
choice remains a compatibility deviation until independently reviewed; Q027
and integrated S05/S06 acceptance remain open.

```sh
bash tools/reference/capture_resolver_reply.sh --stale-zero-ttl
bash tools/reference/capture_native_stale_zero_ttl.sh
python3 -B tools/reference/replay_native_stale_zero_ttl.py --compare \
  evidence/s05/resolver-stale-zero-ttl-daemon-current-a.json \
  evidence/s05/resolver-stale-zero-ttl-daemon-current-b.json
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdns-resolver --test negative_cache s05_cache_admission_002
```

## Pinned disjoint ECS TTL-zero refresh

The [frozen five-step input](resolver-ecs-stale-zero-ttl-inputs.json) sends
client ECS `/25` for `198.51.100.0` and `198.51.101.0` with a configured
upstream maximum `/24`. Both controlled responses report scope `/24`. The
first A has TTL one and becomes stale; the disjoint A stays live at TTL 60.
The first scope then receives a new A with TTL zero, followed by a warm
disjoint read and a final first-scope read. The original process uses the
development-only `DnsServer UDP/Forwarder` path, a positive peer observer,
two separate network namespaces and a 100 ms final peer-quiet window.

Two isolated process pairs (`3093108`/`3093196` and `3094089`/`3094145`)
produced byte-identical [normalized reports](resolver-ecs-stale-zero-ttl-reference.json),
SHA-256 `5bc817bf3532cc0b0170ded21611b670cafc267e308a0587e463987ee81fdfd8`.
The comparator checks exact client and peer packets, capped upstream ECS,
reported public ECS, retained scopes, original TTL, stale state, peer counts,
loaded assembly digests and independent processes. It bounds the aged
disjoint TTL to 58–60 before normalizing it to 59 and rejects ten mutations.
An initial run rejected the reference input's trailing dot before DNS
traffic; two subsequent `/24` client-source runs were useful controls but
did not match the Rust `/25` input. The first `/25` pair captured successfully
while the comparator still expected `/24`; the corrected comparator passed
that raw pair and the fresh second pair. All failed observations remain
ignored under `.reference/resolver-ecs-stale-zero-ttl-runs/`.

The original sent four peer queries across the five steps, counts
`[1, 1, 1, 0, 1]`. It returned the new first-scope A with client TTL **30**
after receiving TTL zero, retained it internally as stale with original TTL
zero, and kept the disjoint A warm. Its cold client replies reported ECS
source `/24`, scope `/24`; the warm disjoint reply reported source `/25`,
scope `/24`. The [Rust explicit-peer regression](../../crates/tdns-resolver/tests/negative_cache.rs)
uses the same name, IDs, client ECS `/25`, upstream cap `/24`, addresses,
TTLs and stale settings. It returns the new A with TTL **0**, removes that
scope, keeps the disjoint A warm without peer work and refetches the first
scope on the next read. Rust preserves public ECS source `/25`, scope `/24`
on all five replies. The client source IP and overall caller deadline differ
between harnesses; both controlled peers replied immediately. The TTL and
retained-state difference remains `S05-STALE-ZERO-TTL`; the cold public ECS
source difference is already tracked as `S05-ECS-CAP-REPLY`.

### Matched native daemon replay

The [first Rust daemon report](resolver-ecs-stale-zero-ttl-daemon-candidate-a.json)
and [independent repeat](resolver-ecs-stale-zero-ttl-daemon-candidate-b.json)
replayed the frozen five client queries and controlled peer responses through
`tdnsd --resolver-config` in two fresh loopback-only namespaces with no other
interfaces or routes. A clean `cargo +1.99.1 build --locked --offline -p tdnsd`
used `CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_INCREMENTAL=0` under an ignored
target directory. Both processes used committed source `f8901a267d31b5fc065a9ce611231cf9f5087f5d`
and executable SHA-256 `1830f9591bbc414b4ca6d007cd22260684d1e24854561093ccd5402a4a6786de`.
The distinct daemon PIDs were `293777` and `293873`. The report SHA-256
digests were `0fe842763c263cf5e0582d2c8c8c00300d2fe135459687341bd00d00d0985a3b`
and `8a4b4f82693e2947e05fdf04717bfd3f6f91ae78058b59bdf2a8258b3b6f685b`.
The offline pair comparator rechecked committed source blobs, exact original
input/reference digests, the executable digest, independent PIDs and 12
cause-specific mutations. It normalized validated loopback source ports and
bounded the live disjoint TTL to 58–60 for pair comparison; both measured 59.

| Step | Original client A / TTL | Rust daemon client A / TTL | Peer requests | Rust client ECS source / scope |
| --- | --- | --- | --- | --- |
| Prime first | `192.0.2.1 / 1` | `192.0.2.1 / 1` | `1` | `/25 /24` |
| Prime disjoint | `192.0.2.2 / 60` | `192.0.2.2 / 60` | `1` | `/25 /24` |
| Refresh first with peer TTL zero | `192.0.2.3 / 30` | `192.0.2.3 / 0` | `1` | `/25 /24` |
| Warm disjoint | `192.0.2.2 / 59` | `192.0.2.2 / 59` | `0` | `/25 /24` |
| Read first after zero | `192.0.2.4 / 60` | `192.0.2.4 / 60` | `1` | `/25 /24` |

Both implementations made peer requests `[1, 1, 1, 0, 1]`; the Rust peer
queries used capped source `/24` and the controlled replies reported scope
`/24`. The original returned source `/24` on cold replies and `/25` on the
warm disjoint reply, while Rust retained `/25` throughout. The original
direct cache observation retained the zero-TTL first scope as stale with TTL
30. **The daemon replay does not expose Rust cache entries.** The separate
in-process Rust regression observes one remaining entry immediately after
refresh, the live disjoint scope; the daemon's zero-TTL client reply and
next first-scope refetch support that behavior without proving internal state.
Both differences remain pending independent adjudication and integrated S05
rerun. The earlier failed clean build stopped at link with `No space left on
device`, before DNS traffic; its build log/provenance remain under ignored
`.reference/native-ecs-stale-zero-ttl-runs/capture.t4Xfl3/`. The first passing
pair before port normalization also remains ignored. Only the normalized
typed reports above are committed.
The preceding source-bound pair remains available as the
[first pre-EDE-policy report](resolver-ecs-stale-zero-ttl-daemon-pre-ede-policy-a.json)
and [independent repeat](resolver-ecs-stale-zero-ttl-daemon-pre-ede-policy-b.json).
The immediately preceding [first report](resolver-ecs-stale-zero-ttl-daemon-candidate-pre-positive-ede-a.json)
and [repeat](resolver-ecs-stale-zero-ttl-daemon-candidate-pre-positive-ede-b.json)
at `0124c25` also agree.
The earlier [pre-UDP pair](resolver-ecs-stale-zero-ttl-daemon-pre-udp-a.json)
and [repeat](resolver-ecs-stale-zero-ttl-daemon-pre-udp-b.json) also remain.

```sh
tools/reference/capture_native_ecs_stale_zero_ttl.sh
python3 -B tools/reference/replay_native_ecs_stale_zero_ttl.py --compare evidence/s05/resolver-ecs-stale-zero-ttl-daemon-candidate-a.json evidence/s05/resolver-ecs-stale-zero-ttl-daemon-candidate-b.json
```

The earlier `--ecs-overlap-live` and `--stale-zero-ttl` captures were rerun
after the runner extension and retained their frozen normalized SHA-256
digests `6f79adfa435b4fc175e1994bf63f2342b3a98e39f412b0fe91c3c65b857fc103`
and `6a68ceed2afab8d2bf360e5ac6e80a0d689fd8c507690dca3bd34c0ef37e8c68`.
The focused Rust suite passed five tests. Locked offline Rust 1.99.1 workspace
suites passed 466 default and 471 DNSCrypt-enabled tests, zero failures and
11 existing ignored probes in each; strict workspace Clippy and formatting
passed in both configurations. The offline evidence verifier passed 212
comparator tests and the upstream API checker matched 287 pairs across 14
pinned source files.
This paired sequence narrows Q027 and Q043; it does not approve the two
compatibility differences or accept S05/S06.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-stale-zero-ttl
python3 -B tools/reference/verify_evidence.py
cargo +1.99.1 test --locked --offline -p tdns-resolver --test negative_cache s05_cache_admission_002_zero_ttl_scoped_refresh_preserves_disjoint_live_answer -- --exact
```

## Admission-runtime pressure and maintenance refresh

The [current replay](cache-maintenance-admission-refresh/README.md) at `8f9330b9`
matches eight original pressure replies and two local-authority answers in two
daemons. Six library processes separately exercise expiry rechecks, exact
byte-pressure victims and FIFO fallback. Versioned qualified build parents,
retained raw auditing and current-source checks preserve those scopes. This
refresh does not close stale-answer or ECS schedules outside the recipe,
production pressure, isolated lock/admission cost, structural coverage or review.
