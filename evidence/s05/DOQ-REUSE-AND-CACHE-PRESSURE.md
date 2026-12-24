# Scoped DoQ connections and native cache admission

At `68700e9`, S03 owns QUIC session and stream lifetime, S05 owns forwarder selection, session identity and cache admission, and S06 exercises the native resolver alongside local authority. S15 records the operating costs. The implementation uses the project's existing Quinn client and Rust cache. Xray supplied two design ideas, reuse of a QUIC connection for multiple DNS exchanges and reclamation of expired records. [Xray QUIC nameserver](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d7fd68a903756b0c6ae3cd6486349/app/dns/nameserver_quic.go) · [Xray DNS cache controller](https://github.com/XTLS/Xray-core/blob/cb0b20ee851d7fd68a903756b0c6ae3cd6486349/app/dns/cache_controller.go)

The [current DoQ view replay](doq-views-lifecycle/README.md) requalifies its
seven-step socket scope after the `0929a981` connection lifecycle changes:
eight recorded daemons, 56 identical original replies and matching default/
reuse connection traces, plus four unchanged-driver controls. The
[current cache/authority replay](cache-maintenance-lifecycle/README.md) also
matches eight original pressure replies beside two local authority
answers, with six separate library assertion processes. The release mappings
and earlier results below retain their recorded source scope.

## S05-FORWARD-005

Two independent pinned Technitium processes each answered two distinct cold names and an immediate repeat of the first name. Both accepted one QUIC connection, negotiated ALPN `doq`, sent DNS ID zero to the peer and produced per-step peer counts of 1, 1 and 0. The comparator checks the full DNS messages before normalizing ephemeral ports. The synthetic peer for the Rust daemon replays the original response bytes and the client checks the complete original reply. [Inputs](resolver-doq-reuse-inputs.json) · [Pinned original](resolver-doq-reuse-reference.json) · [Comparator](../../tools/reference/compare_resolver_pressure_reuse.py) · [Daemon regression](../../crates/tdnsd/tests/forwarding_config.rs)

Enabled reuse gave two distinct source endpoints for four cold requests across two views. The default gave four. The warm repeat stayed off the wire in each mode. The transport regression holds two streams open on one connection, cancels one, observes the stop on the peer, completes the other and exchanges another query after the peer closes the connection. A single deadline covers checkout, handshake and exchange. Replacement after an open failure precedes any stream write. View, namespace generations, TLS name, trust policy, destination and configured source binding constrain reuse. Each forwarder retains at most 16 slots and expires them on checkout after 60 seconds. In-flight streams keep their connection handle. [Transport](../../crates/tdns-transport/src/doq_client.rs) · [Resolver](../../crates/tdns-resolver/src/lib.rs)

Two independently started Advanced Forwarding instances routed clients in separate /32 network groups to the same authenticated DoQ destination. Per-step peer counts were 1, 1, 1, 1, 0, 1, 0. Querying the same name from the second group was cold. Both groups used **one** accepted QUIC connection. Route traces identify both client addresses, private /32 shadow scopes and the selected forwarder. Four fresh Rust daemon processes replayed all seven client packets. All 28 replies matched the original byte for byte, including both warm reads in each process. The independent DoQ peer verified every forwarded query and returned the original peer response bytes. It accepted five connections with default settings and two with reuse enabled. Each group reused its own connection on subsequent cold misses. [Two-group inputs](resolver-doq-views-inputs.json) · [Paired reference](resolver-doq-views-reference.json) · [Rust replay](resolver-doq-views-rust-68700e9.json) · [Replay driver](../../tools/reference/replay_doq_views.py)

The CLI rejects the switch without a forwarding configuration before opening listeners. The first implementation started and announced both DNS and admin listeners for that unsupported combination. Pool tests now exercise LRU eviction after a hit, absolute expiry of a hot slot and differences in peer address, TLS name, trust and source binding. [CLI regression](../../crates/tdnsd/src/main.rs) · [Pool regressions](../../crates/tdns-transport/src/doq_client.rs)

## S05-CACHE-MAINTENANCE-001

The original admitted a 60-second answer, a one-second answer, then another 60-second answer after the short TTL elapsed. With a configured two-entry limit its retained counts were 1, 2, 3 and 3. The last query repeated the first name and received TTL 59 without contacting the peer. The two independent captures agreed on every retained address, TTL and expired flag. [Inputs](resolver-cache-pressure-inputs.json) · [Pinned original](resolver-cache-pressure-reference.json)

On the previous Rust FIFO, the same pressure sequence evicted the still-live first answer. The daemon regression failed when its observer received an extra 50-byte upstream query. The candidate kept the live answer and answered the repeat with zero peer queries. A query to the co-hosted primary zone returned the local address with AA and zero peer queries. The S06 native forwarding-zone backend and explicit Advanced Forwarding have distinct configuration paths. This authority case exercises native admission. [Daemon regression](../../crates/tdnsd/tests/authority.rs)

On pressure the native FIFO examines at most 16 entries per publication for a retention deadline that has passed. It then uses FIFO for any further space. Replacement updates the deadline. Removal updates the cache, reserved bytes and ECS scope index under the same lock. Stale-eligible answers remain eligible for ordinary resolution until their stale deadline, subject to normal FIFO pressure. The reserved-byte estimate includes the deadline. Separate unit cases cover refresh, stale eligibility, byte pressure and index consistency. [Admission](../../crates/tdns-resolver/src/pool.rs) · [Regressions](../../crates/tdns-resolver/src/pool/tests.rs)

At `68700e9`, admissions skip the scan when deadlines are already in FIFO order. Appending a shorter-lived entry records where the ordered suffix begins. Pressure proceeds through the original 16 positions once, including when a byte-limited admission needs several victims. Regressions cover two eligible victims at positions 7 and 16 and the FIFO fallback for an aged entry at position 17. The co-hosted authority replay also matched 21 client and peer observations twice. Both route replays matched 80 cold/warm pairs and both referral passes retained the six documented stricter refusals in each view. [S06 comparison drivers](../../tools/reference/replay_native.sh)

## Reproduction and review

Run the original captures on the pinned .NET checkout and the Rust regressions on Rust 1.99.1.

```sh
bash tools/reference/capture_resolver_reply.sh --doq-reuse
bash tools/reference/capture_resolver_reply.sh --cache-pressure
bash tools/reference/capture_resolver_views.sh --doq-views
cargo +1.99.1 test --locked --offline -p tdns-transport concurrent_doq_streams
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_forward_005
cargo +1.99.1 test --locked --offline -p tdnsd --test authority s05_cache_maintenance_001
cargo +1.99.1 test --locked --offline -p tdns-resolver pressure_rechecks_refreshed_expiry
```

The seven-packet Rust replay takes a release binary and uses the optional development peer `aioquic==1.3.0`. Run it in a fresh loopback namespace with the parent namespace recorded.

```sh
export TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
unshare -Urn python3 -B tools/reference/replay_doq_views.py target/release/tdnsd
```

The locked workspace passed 995 tests with default features and 1,000 with DNSCrypt enabled (15 ignored in each run). Both feature sets passed strict Clippy on Rust 1.99.1. The updated runtime repeated cache publication, scoped negative answers, signed ECS, resolution across zones, and stale recovery in both deadline orders. The offline verifier checks recorded sources against the measured commits. [Cache admission](resolver-admission-cache-68700e9.json) · [Zero-TTL denials](resolver-ecs-zero-denial-native-current-68700e9/) · [Stale recovery](resolver-stale-referral-recovery-b270ae2.json) · [Algorithm suite](pq-dnssec-algorithms-68700e9.json) · [Policy suite](pq-dnssec-policy-68700e9.json)

## Release qualification

The [MSRV and instrumented release trials](../s03/DOQ-CACHE-RELEASE.md) each ran 24 cases twice per feature configuration. A reused connection could be replaced before a stream write. Closure after the write caused no second send. A one-slot peer refused the second view without receiving its DNS query. The first view still answered and the second recovered after peer restart.

The [direct API probes](../s03/doq-query-bounds/README.md) at `45d45388` checked one-shot and pooled calls in 144 processes. Invalid lengths and nonzero IDs returned `InvalidData`. A nonzero ID took precedence over expiry. An otherwise valid expired call returned `TimedOut`. Each rejection completed on the first poll with no peer datagrams over 50 ms. The 12-byte and 65,535-byte controls established peer contact only. These probes have no paired Technitium API capture and carry separate coverage from the daemon.

The [S15 trials](../s15/doq-cache-qualification/README.md) covered packet loss, recovery, allocations and mixed-TTL pressure. Across two runs per binary with a 16-entry cache, all 139,264 responses passed. The previous FIFO refetched the hot answer 128 times and the candidate never did. Each candidate run lasted about 72 seconds.

Q042 still needs representative traffic, target hardware, longer runs and agreed limits. Q033 remains open for [session isolation review](COMPATIBILITY-ADJUDICATION.md#decisions-for-independent-review) and other forwarding cases. Release condition mapping and integrated S05/S06 acceptance remain open. [Earlier loopback profile](../s15/DOQ-CACHE-PROFILE.md)

## Current admission-runtime replay

The [fresh view campaign](doq-views-admission-refresh/README.md) at `8f9330b9`
uses the qualified `9dc5d471` stock build and matches 56 pinned-original replies
in eight recorded daemons, after four unrecorded controls. Five default or two
reused authenticated connections preserve the seven-step view schedule. The
[cache follow-up](cache-maintenance-admission-refresh/README.md) independently
repeats pressure and local-authority controls. Both pass retained raw audit and
current-source verification. Their functional scopes do not refresh historical
release-condition mappings, other lifecycle schedules or Q042 load qualification.
