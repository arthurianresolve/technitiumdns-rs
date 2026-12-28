# Native resolver ECS boundary

**Historical candidate-only diagnostic, S05-ECS-001 / Q043.** The tested
`--resolver-config` route had ECS disabled and treated client ECS as unused
input. At that tested build, its question-keyed pool held a global answer,
the provider omitted outbound ECS, and the reply omitted ECS. The current
native implementation has a separate opt-in UDP/TCP ECS path with scoped
pool entries, described in the [private-source record](RESOLVER-ECS-PRIVATE.md).
Hickory's final response cache remains disabled; the project pool owns final
answer admission. This is a distinct production path from the explicit-peer
scoped cache.

The [controlled daemon probe](../../tools/reference/probe_native_ecs.py)
sends two A queries for the same name through the native UDP-forwarding view,
with client ECS `198.51.100.0/24` and `198.51.101.0/24`. The peer returns one
synthetic A answer without ECS. Two independent daemon processes produced
byte-identical JSON, SHA-256
`edcbeced42080457c47c1e74ae2a51d3399bbbecf9f018f0df68cafe3a546b6b`.
The [record](native-ecs-boundary-candidate.json) reports one peer query with
an empty OPT body, one warm reply with no second peer query during the 50 ms
window, the same A in both replies, and no response ECS option. The daemon
binary SHA-256 was
`43d9d9e49b46f2a5976dbcbce7e8405eb7dfaf273b761409a215d25eecdf0796`;
its Rust production source was unchanged from the earlier integrated rerun.
This probe measures that earlier candidate only. It is not a pinned-original
comparison, an acceptance result or evidence about the new opt-in route.

[RFC 7871 §11.3](https://www.rfc-editor.org/rfc/rfc7871.html#section-11.3)
recommends disabling ECS in default configurations because of cache pressure.
The global answer was a defensible disabled-ECS behavior for this controlled
peer. The opt-in UDP/TCP route now has candidate regressions for prefix caps,
privacy, outbound echo validation, scoped selection, REFUSED retry, negative
and failure isolation, stale selection and client response ECS. Encrypted,
DNSCrypt and iterative ECS remain unsupported by native configuration; the
full native daemon matrix and independent Q043 adjudication remain open.

## Unsolicited peer ECS while native ECS is disabled

[RFC 7871 §7.2.1](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.2.1)
forbids an ECS response to a query without ECS. The native pool has no scoped
key, so admitting such a peer answer would make a potentially tailored RRset
globally reusable. A controlled UDP peer sent an A answer with ECS source and
scope `/24` after observing an outbound query with no ECS. On the pre-fix
`389e1c8` candidate, the first client received `NOERROR` with that A and a
second client received the warm A with **zero** second peer requests. The
focused regression failed with exit 101: `NoError` where `ServFail` was
required. This is a candidate observation.

The [pinned-original capture](resolver-ecs-unsolicited-reference.json) used
the same invalid packet class with ECS disabled on the server. Two fresh
process pairs agreed: the first client at `127.0.0.31` received the scoped A
`192.0.2.10` with `NOERROR`, and the second client at `127.0.0.32` received
the same A with **zero** second peer requests. Neither client query nor the
outbound peer query had ECS; the peer response had source and scope `/24`.
The response to clients omitted ECS. After both client replies, a direct
cache-zone query returned `192.0.2.10` with TTL 60 and no ECS option. The
comparator checked the exact wire packets, typed cache result, peer observer
control, independent process IDs and three loaded assembly digests, and
rejected nine mutation controls. This measures cross-client answer reuse and
cache retention on this UDP forwarding path. The separate
[pinned-original TCP capture](resolver-ecs-unsolicited-tcp-reference.json)
used the same input fields over a framed TCP forwarder. Two independent
processes again returned the scoped A to both clients with one cold peer
request, zero warm peer requests, and a direct cache lookup of the A at TTL
60 without ECS metadata. Its comparator checked the DNS wire bytes after
TCP frame removal and rejected the same nine mutation controls. The
[pinned-original DoT capture](resolver-ecs-unsolicited-dot-reference.json)
repeated this result in two further independent process pairs. Each TLS peer
observed one authenticated handshake requesting `localhost`; the comparator
rejected eleven controls, including changed handshake and requested-name
observations. The [pinned-original DoH/2 capture](resolver-ecs-unsolicited-doh2-reference.json)
used the same DNS fields over an authenticated HTTP/2 POST to `/dns-query`.
Two further capture invocations ran four fresh original processes. Both
normalized reports were byte-identical, SHA-256
`b9928128d8e8ecd71071c1ed6b70699d47fc8a51c98701aa81511ea702063d1c`.
The original accepted the unsolicited scoped A, served it warm to the second
client without another peer request, and retained the A at TTL 60 without
ECS metadata in a direct cache lookup. The DoH comparator checked exact DNS
wire bytes, the HTTP method, version, path, host and media types, loaded
assembly digests, independent process IDs and eleven mutation controls.
The [Rust DoH/2 daemon regression](../../crates/tdnsd/tests/forwarding_config.rs)
uses the same synthetic DNS fields and rejects the unsolicited A with
SERVFAIL. It observes one outbound request, zero second peer requests, a
plain A for a different name, and recovery after the ten-second failure
expiry. This is an intentional security difference, pending independent
review. The [pinned-original DoQ capture](resolver-ecs-unsolicited-doq-reference.json)
used the same DNS fields over authenticated QUIC with `doq` ALPN. Four fresh
processes in two capture invocations agreed on normalized report SHA-256
`ef159e07f15da28631285fb8fbfad75ad7c2de7abcf9faa84316bb7a127d5952`.
The original again accepted the unsolicited scoped A, served it warm across
clients with zero second peer requests and retained the A at TTL 60 without
ECS metadata. The comparator checked exact DNS wire, one QUIC connection,
`doq` ALPN, loaded assembly digests and eleven mutation controls. The first
attempt exited before DNS traffic because .NET could not load MsQuic; the
successful runs loaded the pinned, SHA-256-verified package into the isolated
reference process. The [Rust DoQ daemon regression](../../crates/tdnsd/tests/forwarding_config.rs)
now reaches readiness with an authenticated `quic://` peer and replays those
DNS fields over a loopback DoQ listener. The candidate returns SERVFAIL with
no A for the unsolicited ECS packet, sends no second peer request within the
ten-second invalid-response window, accepts a plain A for another name, and
refetches a plain A after the window. The
[egress transport test](../../crates/tdns-transport/tests/encrypted.rs)
checks `doq` framing, a zero DNS ID, TLS name and CA rejection. This is a
measured, intentional security difference pending independent review.
The first full-workspace MSRV run exposed a DoQ parser failure for bracketed
IPv6 without a port (`quic://[::1]`); the parser now supplies port 853 for
that form. The corrected focused test and full locked offline Rust 1.99.1
workspace rerun both passed. The full `tdns-transport` and `tdns-resolver`
crate suites, all 52 daemon forwarding tests, strict workspace Clippy,
214 evidence-verifier tests and the 287-pair API plan checker also passed.
The original iterative path is now covered by a paired, pinned capture. The
native replay exercises the same admission boundary on the Rust daemon.

### Native iterative unsolicited-ECS control

The [recovery follow-up](iterative-recovery/README.md) returns a new signed
unscoped A after failure expiry. Both validation modes admitted it and
served it warm across clients. The original observations cover only the
first two reads. The repeated invalid-response schedule follows below.

The [synthetic four-authority peer](../../tools/resolver-spike/src/validation_trials/reference_peer.rs)
first returns an ordinary leaf A through the private root, com, parent and
child topology. A separate run attaches an unsolicited `198.51.100.0/24`
ECS option only to the child's A reply, after verifying the outbound question
has no ECS. The [daemon replay](../../tools/reference/replay_iterative_unsolicited_ecs.py)
requires a correlated client SERVFAIL with no A, authority, AD or ECS. It
observes the leaf request from `127.0.0.22`, zero warm peer requests during
the one-second failure interval, then a new leaf request after expiry.
Two independent namespace processes each measured four cold peer requests,
zero warm requests and one after expiry in **each** validation profile. The
ordinary signed-leaf control returned `192.0.2.1` with NOERROR; validation
on also returned RRSIG and AD. An initial test packet with an extra root label
returned FORMERR before reaching the peer; this was a harness error and is
not counted as ECS evidence. This control uses the Rust daemon and a
development-only Rust peer. The [historical normalized candidate report](resolver-iterative-unsolicited-ecs-candidate.json)
at source `fdd2d610` records both validation profiles, typed client replies,
exact peer paths, source commit and SHA-256 digests of the daemon, peer and
relevant sources. Two separate historical invocations produced byte-identical
reports (SHA-256 `c6d0eb810733806dc12b5089649a2a2a4caa306bbfb0a882ec06768d40cb292f`).
The pre-native-UDP [report A](resolver-iterative-unsolicited-ecs-candidate-b830d75-a.json)
and [report B](resolver-iterative-unsolicited-ecs-candidate-b830d75-b.json) were captured
in separate loopback-only namespaces at source `b830d750`. All ten runner and
synthetic-peer process IDs differ. The daemon executable SHA-256 is
`5e1e3c78b5f9e5402fc4c9152fe13e785d2f6d116c496e9811f916e3fd4554e6`;
the peer SHA-256 is
`a2fa46a99fc50e83ed03d68088c6d25c459b4b4820cc7f13df8953a2f9794ed4`.
Both reports have identical normalized profile outcomes and match the
historical report. The first default-debug build failed when the host disk
filled; its log and provenance remain in the ignored run directory. The
low-debuginfo, nonincremental retry passed.

The historical `4df8ca3` [report A](resolver-iterative-unsolicited-ecs-candidate-4df8ca3-a.json)
and [report B](resolver-iterative-unsolicited-ecs-candidate-4df8ca3-b.json) were captured
in independent isolated process sets from source `4df8ca350272a6e600acd11c1dc7198c7b8b54bc`.
All ten runner and peer PIDs (`10845`, `10849`, `10851`, `10855`, `10864`,
`10914`, `10918`, `10920`, `10922`, `10924`) differ. The fresh locked offline
Rust 1.99.1 builds produced daemon SHA-256
`667840b1dee46d4e9c795f3e444b9f5f85eccfd766729ec18b5219eab8ba2ac4`
and peer SHA-256
`735aee676582f8469e31adaf8cf693ba3b61c8719d12db826ee6d083cf04f187`.
Report SHA-256 digests are
`522e84f99607c0a1f9d3e3e79e6290ebd2e2fe4fba358b17660b9cefc3bdb37b`
and `8db99f72a241d12a5d705c87cd634b75a938042e429cab0e6f2e93e046a025c9`.
Both validation profiles retain SERVFAIL without A, AD or ECS on cold, warm
and post-expiry requests, with four cold, zero warm and one post-expiry peer
request. Four deliberate mutations were rejected for answer admission, warm
peer work, ECS scope and signed-control AD. Raw runs remain ignored under
`.reference/native-iterative-ecs-runs/run.Kyksoo/`; only normalized reports
are committed. These historical runs contain no direct Rust cache metadata; the [later iterative observer pair](iterative-cache-boundary/README.md) records no admitted answer and one retained failure.

The historical [iterative run A](resolver-iterative-unsolicited-ecs-candidate-a.json) and [run B](resolver-iterative-unsolicited-ecs-candidate-b.json) at source `d6f6b90b9ab85f46ada56bccd4a88c094c49da36` used ten distinct runner/peer PIDs, daemon SHA-256 `5b8e489ee065fe76b402563b620e78f2925faaf174202e2e59cec1485a396a55` and peer SHA-256 `77ac2a106653918c3c1c63970ba2c902c7e335121534afb073aac5335e1f0252`. Both retained the historical SERVFAIL, zero warm peer requests and one post-expiry refetch in both validation profiles, with four controls rejected. Normalized report SHA-256 digests are `799c371f416da55c7dffc40629ee701d19264d5c5a2cf631815757bf5a42dc33` and `f2e368a6a212a3c4dfe6e1ff8278297075f7d558eb253563e39e6fbadae5d0c2`; the `e3db628` pair remains historical. Raw run `.reference/native-iterative-ecs-runs/run.BjdR8g/` remains ignored. These historical runs contain no direct Rust cache metadata; the [later iterative observer pair](iterative-cache-boundary/README.md) records no admitted answer and one retained failure.

The [pinned-original iterative input](resolver-iterative-unsolicited-ecs-inputs.json)
and [normalized reference report](resolver-iterative-unsolicited-ecs-reference.json)
cover a signed leaf and an unsolicited ECS leaf with DNSSEC validation off
and on. Two separate capture invocations agreed byte for byte (report SHA-256
`dd6c22e2b68ea11ac9980d84816cf24adbd0f2118c86024cf4a37b5cb28ea9ec`).
Each invocation used eight fresh .NET processes, verified all loaded assembly
digests and rejected ten comparator mutations for their intended reasons,
including changed direct cache address and TTL.
The anomalous peer wire contained source/scope `198.51.100.0/24`, while every
outbound query lacked ECS. Original cold clients at `127.0.0.31` and warm
clients at `127.0.0.32` both received NOERROR A `192.0.2.1` without ECS,
with zero additional warm peer requests. Validation off made five cold peer
requests and returned no AD; validation on made nine, returned A, RRSIG and
AD. The normal signed-leaf controls had the same answer and peer counts.
The original's unsolicited cold replies had no EDE; the normal cold controls
had EDE 0. Direct `CacheZoneManager.Query` after each cold and warm client
returned a live A `192.0.2.1` with TTL 60 and no ECS source or scope in every
original process. Validation on also retained the RRSIG. Thus the second
client's warm answer depends on the first invalid response being accepted
into the unscoped cache. The Rust anomalous path made four cold peer requests
in both profiles, rejected the packet before DNSSEC follow-up, and returned SERVFAIL
without AD or ECS. Thus the original and Rust traces establish a real
client outcome, cache-state and peer-work difference, while their DNSSEC query
schedules are intentionally different.

The pinned C# source explains the observed cross-client reuse:
`TechnitiumLibrary.Net/Dns/ClientConnection/DnsClientConnection.cs`
`ValidateResponse` calls `ShadowHideEDnsClientSubnetOption()` when a reply
contains ECS and its query did not. `DnsDatagram.GetEDnsClientSubnetOption()`
then returns null by default for that reply. `DnsCache.CacheResponse()` uses
that getter to derive the cache scope, so it inserts the accepted A as
unscoped. `DnsServer.PrepareRecursiveResolveResponse()` filters ECS out of
the client OPT unless the client requested ECS. This source trace is an
inference about the mechanism, corroborated by the warm reply with no peer
work. The original response has other consumers. After sending a UDP, TCP,
DoQ or DoH reply, `DnsServer.cs` passes the prepared client response to the
optional query log and `StatsManager.QueueUpdate` (lines 2102–2103,
2351–2352, 2505–2506 and 2727–2728 in the pinned source).
`LogManager.Write` (lines 778–875) formats the answer and calls the
shadow-aware `GetEDnsClientSubnetOption()` to print an ECS scope, if present.
`StatsManager` (lines 140–171) counts the response code and response type and
passes that same response to installed `IDnsQueryLogger` apps; the dashboard
reads those counters. A separate cache browser reads stored records and emits
`eDnsClientSubnet` only when their cache metadata has one
(`WebServiceOtherZonesApi.cs` lines 70–158 and `WebServiceZonesApi.cs` lines
889–891). The measured prepared reply and direct cache lookup here both lack
ECS. Therefore the source path indicates that ordinary query logging, stats
and cache listing would describe the unscoped accepted answer, while the
wire and cache captures alone do **not** measure log lines, counter deltas,
dashboard/API JSON or app hook output. Post-processors run before these
reporting calls and need their own S12 hook-order check.

The Rust standard connection adapter creates
`NetError("unsolicited ECS response")`. The iterative child adapter instead
returns `NetError("invalid child query or response")` for unsolicited ECS.
Both are translated to a generic upstream failure and SERVFAIL; neither
reason is retained in a query log or counter. S08 must test response attribution,
bounded invalid-peer diagnostics and redaction against a separately captured
original log/counter baseline. S09 must test the cache browser's ECS metadata
and permissions; S12 must test query logger and post-processor hooks. A
separate original reporting capture can enable `QueryLogManager` in the
isolated iterative fixture, poll the stats queue, and inspect cache-record
metadata without involving a production server. These are explicit future
slice obligations, not measured S05 reporting parity. Q043, independent
deviation approval and integrated S05 acceptance remain open.

The [native connection adapter](../../crates/tdns-resolver/src/backend.rs)
now rejects unsolicited ECS before the response reaches Hickory resolution,
DNSSEC diagnostics or the project cache, and fails closed if an outbound
native request unexpectedly contains ECS. The [direct child adapter](../../crates/tdns-resolver/src/backend/child.rs)
applies the same response guard. The corrected [UDP daemon regression](../../crates/tdnsd/tests/resolver_failure.rs)
uses the same A, TTL and ECS fields with clients at `127.0.0.31` and
`127.0.0.32`: both get SERVFAIL with no A and zero second peer requests.
It then refetches after the bounded failure lifetime, accepts a plain A and
serves it warm across those clients. The [child regression](../../crates/tdnsd/tests/authority/child.rs)
rejects an unsolicited scoped A and accepts an ordinary A for another name.
The [native TCP regression](../../crates/tdnsd/tests/resolver_failure.rs)
uses a framed controlled peer that accepts either a reused connection or a
new connection. The outbound TCP question has no ECS. Both clients receive
SERVFAIL after the unsolicited scoped A, with zero second peer requests;
after failure expiry, one plain A is fetched and served warm across clients.
The [explicit DoT forwarding regression](../../crates/tdnsd/tests/forwarding_config.rs)
uses a disposable trusted TLS peer and the pinned DoT fixture. Both clients
receive SERVFAIL without the scoped A. Its first version confirmed the first
upstream request but failed the zero-second-peer-request assertion: the
explicit `PeerForwarder` had no retained invalid-response state. The
[bounded correction](../../crates/tdns-resolver/src/lib.rs) keeps an invalid
response for ten seconds under the route, TLS trust and query flight key, with
at most 1,024 entries or the configured cache-entry limit, whichever is
smaller. It also charges the duplicated query/key storage against the smaller
of 1 MiB and the configured cache byte limit; allocator overhead remains
outside this accounting. The corrected test observes zero second peer
requests and confirms
that a different name still reaches the peer, returns a plain A and warms
across clients. After 10.1 seconds the original name reaches the peer again,
accepts a plain A and serves it warm across clients. This timed recovery
passed twice; a deterministic unit test also checks expiry and capacity
without waiting for wall time. This covers the explicit single-peer DoT path.

The [multi-peer daemon regression](../../crates/tdnsd/tests/forwarding_config.rs)
uses two controlled UDP targets on one route. Both return unsolicited scoped
ECS answers to a query without ECS; the first client receives SERVFAIL without
an A, and the second client receives SERVFAIL with zero additional peer
requests. A different name on the same route sends one invalid ECS reply and
one plain A; the plain A wins and serves warm to another client with zero new
peer requests. After 10.1 seconds, the original name reaches both targets,
accepts a plain A and serves it warm across clients. The invalid-response
cache now keys the ordered target set, route, validation generation and
normalized question, and shares the existing 1,024-entry/1 MiB bounds with
single-peer failures. The new test initially failed with exit 101 on source
`c4f760d` because the second client sent another peer request. The test-only
failing state was uncommitted, so its exact failing run is a reproduction gap;
the corrected source passed the focused regression. This is candidate-only
evidence. The pinned-original [two-target capture](resolver-ecs-unsolicited-multi-reference.json)
now supplies the corresponding mixed-peer schedule with the same alternate
name and client IDs as the Rust regression: both UDP targets saw the ECS-free
query; target zero returned the unsolicited `/24` scoped A and the
original answered with that A before the held plain target replied. The
second client received the scoped A warm with zero additional peer requests.
Four fresh isolated processes in two capture invocations agreed on the
normalized report, SHA-256
`0733ed74a74b576359d99cb3f895df0d9a0044017de8781f54b0c6327f274c8e`.
The comparator checked exact client and peer packets, both selected routes,
two positive peer observer controls, four loaded assembly digests and eleven
mutation controls. A direct core cache-zone lookup returned no entry on this
Advanced Forwarding path; the warm client result proves answer reuse but does
not identify its internal cache owner. The separate
[all-invalid two-target capture](resolver-ecs-unsolicited-multi-all-invalid-reference.json)
uses the same base name and client IDs as the Rust all-invalid regression.
Both peers returned unsolicited `/24` scoped A answers; the original returned
the first peer's A before the second replied and served it warm with zero new
peer requests. Four further isolated processes in two capture invocations
produced the same normalized report, SHA-256
`f33cb00ca023938a561958f56d306432da7c87fc16a3385de6e570a1d3486f12`.
The comparator rejected twelve controls, including removal of ECS from the
second peer. The direct core cache lookup again had no entry. Encrypted
multi-target routes remain unmeasured.
The first exploratory wrapper exited 2 after both processes because the new
comparator file was not yet present; it was a harness failure. Two subsequent
full capture invocations and the offline evidence verifier passed.

A separate candidate-only mixed-failure control covers invalid ECS from one
UDP target after a TCP target has closed with an I/O failure. The earlier
last-error aggregation on `59936b8`, with the uncommitted test added, returned
`Err(InvalidResponse)` and failed the focused test with exit 101. This could
suppress retry of the entire route for ten seconds even though the TCP target
had an operational failure. The corrected aggregation retains the non-invalid
I/O error, and the next query reaches the UDP target and accepts a plain A.
The focused Rust integration test then passed. The test now exercises both
arrival orders: the TCP failure before the invalid UDP reply, and the invalid
UDP reply while the TCP connection remains open before that connection closes.
In both cases the route remains immediately retryable and accepts a plain A
on the next query. This remains candidate-only evidence. The failing test state
was uncommitted, so the exact failing source is a reproduction gap. A test-only name
shadowing error first prevented compilation and was corrected before the
product regression was exercised.

The [pinned-original mixed TCP/UDP capture](resolver-ecs-unsolicited-mixed-io-reference.json)
configured a TCP peer before a UDP peer on one Advanced Forwarding route. The
TCP peer received the ECS-free question and sent a reset without a DNS reply.
After a 100 ms hold, the UDP peer returned a scoped A with unsolicited `/24`
ECS. The original returned that A to the first client and served it warm to
the second without another TCP connection or UDP request during the 100 ms
observation window; the direct core cache lookup had no entry. Four fresh
isolated processes in two capture invocations yielded byte-identical
normalized report SHA-256
`5d52b899f5cf0e8262988879781f47e1d587bd2751781e719cb1a2968bac9718`.
The comparator checked exact DNS packets, both selected routes, TCP and UDP
peer controls, loaded assembly digests and thirteen mutation controls. The
first exploratory run failed its TCP observer control because the control
socket used the wrong address family. A corrected run captured both processes
but exited 2 because its comparator had not yet been added. The two later
full runs passed. The TCP reset is a controlled peer action; the server's
internal exception category was not observed. This reference shows the
original accepts the invalid UDP answer in this schedule, while Rust
deliberately rejects it and keeps the mixed-failure route retryable.
The focused [multi-error decision collector](../../tools/decision-coverage/s05_multi_error.py)
profiles the last-error guard in three independent test processes on the
committed source `0172f35`. The [normalized observation](multi-error-decision-candidate.json)
maps the same compiled `record_multi_error` occurrence at line 608, columns 8
and 59. An invalid reply after `Some(Busy)` takes `FF` and retains `Busy`;
`TimedOut` after `Some(Busy)` takes `T-` and replaces it; a first invalid
reply takes `FT` and stores `InvalidResponse`. Each function ran once and each
test assertion passed on Rust 1.99.1. The source, collector, lockfile, binary
and individual profiles have SHA-256 digests in the observation. `FF`/`T-`
and `FF`/`FT` are candidate independence pairs. The first pair completes
the skipped `is_none()` from the unchanged `Some(Busy)` input; the second
holds the invalid-response input fixed. LLVM 23.1.5 reported **zero native
MC/DC records**, so this provides branch-path diagnostics only and earns no
MC/DC credit. Pair-rule/tool validation and independent review remain open.
Cache admission, expiry, eviction and the other S05 decisions remain
unmeasured for MC/DC. Raw profiles and executable stay under ignored
`.reference/`; the report contains no DNS capture or deployment configuration.

```sh
python3 tools/decision-coverage/s05_multi_error.py
python3 tools/decision-coverage/s05_multi_error.py --replay \
  .reference/s05-multi-error.w5fuuco4
```
The initial DoT test and its extra peer request were observed with an
uncommitted test on source `7c7b715`; there is no immutable failing candidate
commit for that intermediate state. Reproducing the missing suppression
requires running this test against that source with the test-only additions,
so this result is a recorded reproduction gap rather than independently
reviewable failing-run evidence.
This conservative response admission is registered as
`S05-ECS-UNSOLICITED`. The Rust rejection is an intentional security
deviation from the measured original UDP, TCP, DoT, DoH/2 and DoQ behavior;
independent review and the wider Q043 matrix remain open. This historical
disabled-route probe does not establish opt-in native ECS forwarding.

The first exploratory packet used a trailing-dot name with the old synthetic
question encoder and received FORMERR before reaching the peer. The encoder
correction in `cf7fce6` and its regression test remove that harness error;
the result above uses a valid question and observes the controlled first peer
request. Raw packets and temporary resolver configuration remain outside Git.

In the pinned [DnsClient source](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary.Net/Dns/DnsClient.cs#L4694-L4705),
the response path checks for a missing ECS response option only when the
request itself has ECS. The measured result shows that this branch does not
reject an unsolicited ECS response when the request lacks ECS. The direct
cache lookup confirms the scoped A was retained without ECS metadata; the
capture does not isolate every intermediate admission decision.

```sh
bash tools/reference/capture_resolver_reply.sh --ecs-unsolicited
bash tools/reference/capture_resolver_reply.sh --ecs-unsolicited-tcp
bash tools/reference/capture_resolver_reply.sh --ecs-unsolicited-dot
bash tools/reference/capture_resolver_reply.sh --ecs-unsolicited-doh2
bash tools/reference/capture_resolver_reply.sh --ecs-unsolicited-doq
bash tools/reference/capture_resolver_views.sh --multi-ecs-unsolicited
bash tools/reference/capture_resolver_views.sh --multi-ecs-unsolicited-all-invalid
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config \
  s05_ecs_001_dot_rejects_unsolicited_peer_ecs_before_global_cache -- --exact
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config \
  s05_ecs_001_multi_peer_invalid_responses_are_bounded_and_recover -- --exact
cargo +1.99.1 build --locked --offline -p tdnsd
for pass in a b; do
  python3 -Bu tools/reference/probe_native_ecs.py target/debug/tdnsd \
    > ".reference/native-ecs-$pass.json"
done
diff -u .reference/native-ecs-a.json .reference/native-ecs-b.json
sha256sum .reference/native-ecs-a.json
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
outer=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; python3 -B tools/reference/replay_iterative_unsolicited_ecs.py target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike "$1"' sh "$outer"
# Repeat the preceding command in a second independent namespace.
bash tools/reference/capture_native_iterative_ecs.sh
python3 -B tools/reference/check_iterative_ecs_candidate.py --historical-report \
  evidence/s05/resolver-iterative-unsolicited-ecs-candidate.json
python3 -B tools/reference/check_iterative_ecs_candidate.py --compare \
  evidence/s05/resolver-iterative-unsolicited-ecs-candidate-a.json \
  evidence/s05/resolver-iterative-unsolicited-ecs-candidate-b.json
```
