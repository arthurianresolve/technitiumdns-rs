# S05-FORWARD-002 same-priority multi-target reference

The pinned [DnsServer concurrent forwarder path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5640-L5716)
starts same-priority FWD records together and accepts the first NoError,
NXDomain or YXDomain response. The isolated [capture runner](../../tools/reference/ResolverViews/ResolverMultiTarget.cs)
uses the original Advanced Forwarding app to emit two UDP FWD records for
one client view and one name. Both controlled peers must receive the query
before either peer is answered. First-success, second-success,
first-failure-then-success and two-peer failure schedules are pinned in the
[inputs](resolver-multi-target-inputs.json).

The [normalized reference](resolver-multi-target-reference.json) records
two captures of each schedule. Both runs agreed byte for byte after
normalizing original upstream DNS IDs and ephemeral ports. Run directories
`run.oaNXmH` and `run.danpL1` each contain eight distinct .NET process IDs.
Their normalized report SHA-256 is
`2ca40783a616c063ca057cca8266aab3262e795e1a4c64d19a52a10025f00a13`.
All eight processes loaded DnsServerCore 15.6.2.0,
TechnitiumLibrary.Net 15.2.1.0, DnsServerCore.ApplicationCommon 10.2.0.0
and AdvancedForwardingApp 5.2.0.0 at the SHA-256 digests in the report.
The comparator independently parsed both peer queries, synthetic replies,
and the final client reply; it rejected five changes to peer selection,
peer count, answer, assembly identity and process independence.

| Schedule | Both peers queried | First synthetic reply | Client result |
| --- | --- | --- | --- |
| First peer succeeds | Yes | peer 0 NoError | `192.0.2.11`, TTL 60 |
| Second peer succeeds | Yes | peer 1 NoError | `192.0.2.12`, TTL 60 |
| First peer fails | Yes | peer 0 SERVFAIL, then peer 1 NoError | `192.0.2.12`, TTL 60 |
| Both peers fail | Yes | peer 0 SERVFAIL with EDE 22, then peer 1 REFUSED with EDE 23 | SERVFAIL, five ordered EDE diagnostics |

In the all-failure case, the original client reply contains the second peer's
EDE 23, a generated EDE 22 naming that peer, EDE 13 naming the question, then
the first peer's EDE 22 and a generated EDE 22 naming that peer. The
[comparator](../../tools/reference/compare_resolver_multi_target.py) checks
the exact client and peer wire bytes, including these option payloads and
their order. The report's group digest is
`706c435f703f930080f06283570288ff9b60ad324fffc8451e2a973f81424b89`.

An initial disposable probe failed with `Wrong question at peer 0` because
the observer assumed the original upstream transaction ID would equal the
client ID. The original resolver chooses separate upstream IDs. The runner
now records and validates each peer's ID independently; the failed probe
stays under ignored `.reference/multi-target-probe/` and received no
acceptance credit.
The EDE extension first failed to compile because the runner lacked the
`EDnsOptions` namespace import. Its first complete capture then failed the
old comparator's peer-wire expectation. Both failed observations remain in
ignored `.reference/resolver-multi-target-runs/`; the comparator was extended
and re-run before the second independent capture.

```sh
bash tools/reference/capture_resolver_views.sh --multi-target
bash tools/reference/capture_resolver_views.sh --multi-target
python3 -B tools/reference/verify_evidence.py
```

The capture script verifies the two pinned source revisions, rebuilds the
original app and runner with .NET 10.0.405, checks the app and loaded
assembly digests, and runs each trial in a fresh network namespace.
Raw captures and server configuration remain ignored under `.reference/`.

This establishes concurrent dispatch, first-success selection and one
all-failure EDE order for two same-priority UDP targets. It does not prove
loser socket cancellation, cross-transport behavior, priority ordering,
DNSSEC validation, warm cache behavior or arbitrary failure aggregation.
Those remain open for S05 acceptance.

## Rust candidate

Implementation commits: `4e6df163770b6a3c153f65e9e4a56cd4e1382691`
(first-success selection) and `89db533ea0175d32275cbaa5f8e6e57834a6b96f`
(all-failure diagnostics and privacy bound). Route-wide sharing is in
`e949e0d54fa77de66b29e72a9dc0a15b6703bc7c`.

The [resolver selection](../../crates/tdns-resolver/src/lib.rs) starts one
bounded task per concrete route target. It returns the first NoError,
NXDOMAIN or YXDOMAIN result; a SERVFAIL does not end the race. A shared
winner claim prevents a nearly simultaneous successful loser from publishing
to the common cache. After selection, pending tasks are aborted. A warm
answer is checked before starting peer work.

The [daemon packet replay](../../crates/tdnsd/tests/forwarding_config.rs)
uses the pinned input and reference files. A fresh process for each schedule
queries both loopback peers before either receives a reply. The observed
client A answer and TTL match each reference schedule. The failed-first case
holds the client without a reply until the second peer succeeds. A new-ID
warm client gets the winning A with zero new peer packets over a 50 ms window
per peer. The [simultaneous response regression](../../crates/tdns-resolver/tests/multi_target.rs)
repeats eight trials; each has one retained cache entry and the same winning
answer on a warm read with zero new peer packets over 20 ms per peer. It also
checks that NXDOMAIN and YXDOMAIN win after a held SERVFAIL. Those two status
cases are code and synthetic regression checks, not matched reference captures.
The matched all-failure replay checks SERVFAIL and all five EDE fields after
replacing only the reference's pinned peer endpoints with the Rust candidate's
deliberate `upstream` label. The first candidate run returned REFUSED; its
failed assertion is preserved in the [candidate regression record](resolver-multi-target-candidate-regression.json).
A subsequent run matched
the status and fields. A harness-only failure then exposed the expected
disposable peer-port difference; the test now applies the documented privacy
transformation and checks that no configured peer address appears in its
generated diagnostics.
The wire boundary also removes the diagnostic tail if the aggregate would
exceed the DNS encoding limit, keeping the latest peer's fields and the
SERVFAIL reply encodable. A regression with two 40 KiB EDE payloads verifies
this bound. The original oversized case has not been captured; its potential
deviation is recorded separately.
During the full Rust workspace run, the invalid-startup control collided with
a concurrent daemon at the fixed default administration port. The test now
uses a disposable loopback administration port; the observed failure and fix
are recorded in the [candidate regression record](resolver-multi-target-candidate-regression.json).

At the initial review, two deliberate admission rules were recorded in the
[compatibility deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv):
more than 64 configured targets fail before readiness, and multi-target
routes with serve-stale enabled failed before readiness. The 64-target rule
remains; the combined-mode guard was replaced by the route-aware stale cache
described below. Their pinned-server behavior is measured below.

### Why the Rust daemon rejects 65 targets

The hard boundary was introduced in `4e6df163` with first-success forwarding.
[`Prepared::load`](../../crates/tdnsd/src/forwarding.rs) sums the declared
address counts for each active rule and returns `InvalidData` when the total
exceeds 64. [`resolve_first_success`](../../crates/tdns-resolver/src/lib.rs)
has a second `candidates.len() > 64` guard. The first guard runs before the
daemon writes readiness, so a 65-target route prevents startup. This is a
project-owned resource policy, not an upstream parsing limit. The resolver
spawns one task per selected target in a `JoinSet`; all targets share the
resolver's active-work semaphore. Its default is 64 permits and its CLI range
is 1–64. A lower configured active limit can queue peers even for a route
within the static cap. Thus the guard bounds spawned jobs per lookup; it does
not by itself prove 64 peers always run concurrently.

The cap also protects the current target-mask representation. Adaptive
health scheduling stores delayed targets in a `u64`, with one bit per target.
Index 64 has no representable bit. The loader and resolver now use the same
`MAX_MULTI_TARGETS` constant, and the mask conversion uses checked shifts; an
unrepresentable index is rejected by the resolver before fanout rather than
panicking or wrapping. A larger route limit still requires replacing the
fixed-width mask and separately defining how per-route target count interacts
with active-work concurrency. The current 64 cap is a correctness invariant
for this implementation as well as a task-burst bound; existing load evidence
does not establish that it is the right long-term production ceiling.

The focused Rust daemon boundary replay now creates 64 disposable UDP peers,
starts one active rule with all 64 targets, and withholds every peer reply
until all 64 peers have received the same question. With the default
64-permit active-work budget, all 64 queries arrived before the first reply;
peer 0 then returned the pinned `192.0.2.11` answer at TTL 60. A new-ID warm
request reused that answer and sent no packet to any of the 64 peers in the
50 ms quiet window. The existing 65-target startup control still observes
an error and no readiness announcement. A separate daemon control started
with **65 distinct rules containing one target each** and resolved a name in
rule 65, confirming that the admission limit counts targets per active rule,
not rules globally. These Rust controls use disposable ports and do not claim
performance sizing or parity above 64 targets.

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_forward_002_daemon_queries_every_peer_at_the_64_target_boundary -- --exact
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_forward_002_allows_65_rules_with_one_target_each -- --exact
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config forwarding_config_rejects_unavailable_route_capabilities_before_readiness -- --exact
```

The [pinned boundary inputs](resolver-multi-cap-inputs.json) configured 64
and 65 distinct UDP targets in a disposable network namespace. The original
Advanced Forwarding app admitted both configurations. Before any peer was
answered, the isolated observer received a valid query at **every**
configured endpoint: 64/64 and 65/65. Peer 0 then returned `192.0.2.11` at
TTL 60, and the original client received that answer. Four fresh .NET
processes in each of two capture runs produced the same
[normalized report](resolver-multi-cap-reference.json), SHA-256
`7f9beb65e8579066419cfd915529e735f557c4b5fbaea45ba00a26b2771ca034`.
The comparator checks exact query packets, endpoint order, source address,
client reply, loaded assembly SHA-256 and process independence. It rejected
five mutations. The first capture exited only because the comparator had not
yet been written; its raw observations were retained under ignored
`.reference/resolver-multi-cap-runs/run.WCh0bw/` and later passed the completed
comparator. The second capture passed directly under `run.f6xwRU/`.

```sh
bash tools/reference/capture_resolver_views.sh --multi-cap
bash tools/reference/capture_resolver_views.sh --multi-cap
python3 -B tools/reference/verify_evidence.py
```

This establishes a compatibility difference at 65 targets. Keeping a bounded
fan-out protects the Rust daemon from a configuration-driven task burst, but
the exact ceiling and its interaction with the active-work budget need an
operator-facing decision and load evidence. Raising the constant alone would
not preserve the original's 65 pre-reply peer queries under the default
64-permit budget. A [five-sample loopback resource diagnostic](FORWARDING-FANOUT-RESOURCE.md)
measured the active-work contention and process RSS at 1, 8 and 64 targets;
it does not establish a safe production ceiling. `S05-MULTI-CAP` and S05
acceptance remain pending independent review; no Rust production limit changed
in this capture.

### Two-target stale refresh in the pinned server

The [synthetic inputs](resolver-multi-stale-inputs.json) prime a one-second A
answer from peer 0, allow it to expire, and hold fresh queries at **both**
same-priority UDP peers. The original client received the old `192.0.2.11`
with TTL 30 and EDE 3 after its 600 ms stale wait, before either peer was
released. Releasing peer 0 produced a warm `192.0.2.21` at TTL 20; releasing
peer 1 in a separate process produced `192.0.2.22` at TTL 20. Both warm reads
made zero observed peer requests with each peer observer armed before the warm
query and held for 50 ms after its reply. The route
observer saw the same two selected peers for prime, refresh and warm queries.

Four fresh .NET processes in each of two isolated capture runs produced the
same [normalized report](resolver-multi-stale-reference.json), SHA-256
`adfadb481249c3bb7732d1879393747baad54bc43b486f30c77f516220bfb28c`.
The comparator checks exact client and peer packets, both held peer queries,
the stale EDE, selected replacement, route, loaded assembly SHA-256, process
independence and the positive observer. It rejected six mutations. The first
run exited after capture because its comparator had not yet been written; its
raw observations under ignored `.reference/resolver-multi-stale-runs/run.ZXgspE/`
later passed. After moving the warm observer ahead of the query, fresh runs
`run.2QwvmE/` and `run.tTEqvN/` each passed and reproduced the same normalized
report byte for byte. Raw observations remain ignored under `.reference/`.

```sh
bash tools/reference/capture_resolver_views.sh --multi-stale
bash tools/reference/capture_resolver_views.sh --multi-stale
python3 -B tools/reference/verify_evidence.py
```

The initial Rust candidate rejected this combined mode before readiness.
The reference capture proves the two successful replacement schedules only;
the candidate correction and remaining checks are recorded below.

The separate [early failure inputs](resolver-multi-stale-failure-inputs.json)
prime the same one-second answer, then answer both peer refresh queries with
SERVFAIL immediately. The client received the old A with TTL 10 and EDE 3
before the 600 ms stale wait. Its immediate warm read returned the same old
answer, TTL 10 and EDE 3, while observers armed before that read measured zero
peer requests through a 50 ms post-reply window. Both independent process
pairs gave the same [normalized failure report](resolver-multi-stale-failure-reference.json),
SHA-256 `777cf77b9e72100e3d78b4873589ec3edd3974cf2790143cd00d60d8731bc02a`.
The comparator checks exact query and SERVFAIL packets, client replies, EDE,
route, loaded assemblies and independent process identities. It rejected
seven mutations. The first capture under ignored `run.9DqWlm/` exited after
capture because its comparator had not yet been written; the completed
comparator accepted its observations. Fresh `run.QjqhZR/` passed directly.
The expanded runner also repeated the successful schedules in `run.UX6twr/`;
its normalized report was byte-identical to the earlier success report.

```sh
bash tools/reference/capture_resolver_views.sh --multi-stale-failure
bash tools/reference/capture_resolver_views.sh --multi-stale-failure
python3 -B tools/reference/verify_evidence.py
```

The failure capture does not exercise negative replacement, cancellation,
second views or signed data.

The [negative refresh inputs](resolver-multi-stale-negative-inputs.json)
prime the same one-second A and hold both peer queries until the client
receives stale A with TTL 30 and EDE 3. Either selected peer then returns
NXDOMAIN with an SOA at TTL 20. The next client read receives that NXDOMAIN
and SOA, with zero observed peer requests after the warm query. Two process
pairs gave byte-identical [normalized negative results](resolver-multi-stale-negative-reference.json),
SHA-256 `46e1da8fa5390ff665676a46e71bcac54edc6cc250fcaa6477f4ccc39ed6b7f7`.
The comparator checks exact query, synthetic SOA and client reply packets,
route, loaded assemblies and process independence; eight mutations were
rejected. The first capture under ignored `run.vootyX/` exited only because
the comparator was not yet present, then passed the completed comparator.
Fresh `run.4Qvzyv/` passed directly.
Post-change successful and early-failure reruns `run.sukhse/` and `run.XmKpsS/`
also reproduced their respective pinned normalized reports byte for byte.

```sh
bash tools/reference/capture_resolver_views.sh --multi-stale-negative
bash tools/reference/capture_resolver_views.sh --multi-stale-negative
python3 -B tools/reference/verify_evidence.py
```

### Two private views with stale multi-target routes

The [two-view inputs](resolver-multi-stale-views-inputs.json) prime the same
name from two private `/32` client views through the same two forward targets.
View 0 receives `192.0.2.11` and view 1 receives `192.0.2.12`, each at TTL 1.
After both expire, each view holds two refresh queries and receives its own
stale answer at TTL 30 with EDE 3. Releasing the corresponding peer gives
that view a warm `192.0.2.21` or `192.0.2.22` at TTL 20. Both orders were
captured. Each warm query made zero observed peer requests; the route observer
recorded the selected target set and separate private shadow markers.

Two isolated capture runs under ignored `run.RGurxf/` and `run.HxjPAP/`
used four fresh .NET processes each. They produced the same
[normalized report](resolver-multi-stale-views-reference.json), SHA-256
`719524fb2072cd82f7f0915360fcdcf162773db31d5619090c3c5a5632e83213`.
The comparator checks client and peer packet bytes, loaded assembly digests,
route markers and distinct processes; seven mutations were rejected. The
offline verifier pins the input and normalized report as a separate group.

```sh
bash tools/reference/capture_resolver_views.sh --multi-stale-views
bash tools/reference/capture_resolver_views.sh --multi-stale-views
python3 -B tools/reference/verify_evidence.py
```

### Sole TCP caller disconnect during stale refresh

The [disconnect inputs](resolver-multi-stale-disconnect-inputs.json) prime a
one-second answer, then send a framed TCP query from the same private view
while both same-priority peers are held. The sole TCP caller closes before
the 600 ms stale wait. At about 2700 ms after disconnect, beyond the 2500 ms
client timeout and before the 4000 ms forwarder timeout, the pinned server
still had one resolver worker. Peer 1 then returned `192.0.2.22` at TTL 20.
The next UDP query received that answer with zero new peer queries. The
[normalized report](resolver-multi-stale-disconnect-reference.json) records
the observed worker count separately from the warm client outcome.

Two isolated capture runs under ignored `run.B7toqk/` and `run.AKglEF/`
used four distinct .NET processes and produced identical normalized report
SHA-256 `538e7e77b63a20c7af89017503d6928bf69f39bdcd46efabd023a34ea4472050`.
The first comparator invocation rejected a proposed TCP mutation that
changed no byte; its raw observations were retained. After correcting that
control, both runs passed and seven mutations were rejected. The comparator
checks TCP framing, peer and client packets, private route, loaded assembly
digests and process independence.

```sh
bash tools/reference/capture_resolver_views.sh --multi-stale-disconnect
bash tools/reference/capture_resolver_views.sh --multi-stale-disconnect
python3 -B tools/reference/verify_evidence.py
```

### Joined UDP caller after TCP disconnect

The [joined-caller inputs](resolver-multi-stale-joined-disconnect-inputs.json)
prime a one-second answer, hold both refresh peers for a framed TCP caller,
then issue a UDP query from the same private `/32` view. The UDP caller was
still pending when the TCP caller closed. The pinned server retained one
refresh worker both immediately after the close and after the joined caller
received stale `192.0.2.11` at TTL 30 with EDE 3. No additional peer query
was observed after the join. Releasing peer 1 then produced a warm
`192.0.2.22` at TTL 20 without another peer query. The
[normalized report](resolver-multi-stale-joined-disconnect-reference.json)
records those observations separately.

Two isolated captures under ignored `run.lznXUN/` and `run.qGwYCd/` used
four distinct .NET processes and produced the identical normalized SHA-256
`449d47a603752beda86b1ce8114cf910b3d8189fee4e59f34c09a69d4abc73b8`.
The comparator checked exact peer and client packets, private route, loaded
assembly digests and process independence, and rejected nine controls. A
repeat of the earlier sole-caller capture under `run.lZ0IU9/` produced its
unchanged normalized SHA-256
`538e7e77b63a20c7af89017503d6928bf69f39bdcd46efabd023a34ea4472050`.

```sh
bash tools/reference/capture_resolver_views.sh --multi-stale-joined-disconnect
bash tools/reference/capture_resolver_views.sh --multi-stale-joined-disconnect
bash tools/reference/capture_resolver_views.sh --multi-stale-disconnect
python3 -B tools/reference/verify_evidence.py
```

### Rust route cache and candidate replay

The candidate now admits the combined mode. It stores a multi-target answer
under the exact ordered target set, policy namespace and unsigned query with
its transaction ID cleared. The route entry uses the existing bounded answer
cache and its single entry and byte budget. Peer jobs in this mode do not
publish per-peer cache entries; the selected reply alone can replace the
route entry. This prevents a previous peer's stale answer from overriding a
later winner or a new NXDOMAIN with an SOA. A failed refresh marks the route
entry for retry, while the worker may continue after a client receives stale
data. Mixed stale policies across one candidate set remain unsupported.

The first focused Rust regression failed because no peer query was emitted
while the guard was active. After route caching, the two selected-positive
and early-SERVFAIL/late-NXDOMAIN resolver tests passed. The first daemon
replay then exposed a premature TTL decrement: a warm answer had TTL 19
instead of the pinned 20 after about 100 ms. Whole-second timestamps were
crossing a clock boundary. The resolver now tracks cache expiry, age and
retry deadlines in monotonic milliseconds, converting DNS TTLs to seconds
only when formatting a reply. The corrected daemon replay passed with TTL 20.
The [candidate regression record](resolver-multi-stale-candidate-regression.json)
keeps both failures and their corrected tests.

The measured success, early-failure and late-negative schedules now have
resolver socket regressions and daemon replay. The daemon test holds both
peer refresh queries, returns two early SERVFAILs or releases an NXDOMAIN
with an SOA from either peer, then checks the stale reply, warm replacement
and zero new peer packets. Its assertions read the independent original
reports. The [follow-up record](resolver-multi-stale-candidate-regression.json)
identifies the tested daemon commit and locked workspace runs.
The Rust daemon replay matched both two-view orders: two peer queries per
prime and refresh, distinct stale and warm answers, and zero new peer packets
on warm reads. The TCP disconnect replay remaps the disposable reference
client address to loopback, closes the only caller, waits beyond its timeout,
then checks that peer 1's released answer reaches the warm UDP caller with
no additional peer request. It does not expose a Rust internal worker count.
A second daemon replay sends a joined UDP query before closing TCP, checks
that it stays pending until the stale reply, and verifies stale A TTL 30,
EDE 3, the released peer 1 answer on a warm read and zero extra peer packets.
It infers surviving work from the fresh warm answer; Rust internal worker
count is not exposed by this test.
A candidate-only test keeps route and direct-peer entries under one cache
entry limit. Signed data, public ECS and exact-query cache partition remain
unmeasured in this combined mode. Full integrated comparison, structural
coverage and independent review remain open; this work does not accept S05.

The original-generated EDE text exposes concrete peer addresses. The Rust
candidate omits those addresses from generated diagnostics while retaining
the upstream-provided EDE data, codes and ordering. The
[deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
records this deliberate disclosure reduction for review.

The reference does not yet cover other all-failure combinations, cross-transport
targets, differing EDNS or route sets, priority ordering or stale refresh after
one target fails. The [two-client reference](RESOLVER-MULTI-TARGET-SHARING.md)
now measures concurrent flight sharing for clients on the same address and
separate work across two private `/32` views. The native candidate has a separate
route-wide flight registry for exact unsigned A queries. Its key includes the
complete original query apart from ID and every target's namespace, address,
transport and TLS trust identity. One caller waiter is consumed per client;
peer work retains its own four-second budget after a caller leaves. The
[resolver regressions](../../crates/tdns-resolver/tests/multi_target.rs)
observe one query per peer while two clients share a held route, a later
client receiving the answer after the first times out, a sole expired caller
leaving a worker to fill the cache, separate work for routes with one common
peer, and a peer timeout distinct from a client wait timeout. The first
route-isolation test timed out because the fixture permitted only two active
jobs for four requested peer jobs; its capacity was corrected to four before
the passing run. The matching original-server observations cover only the
two schedules in the linked reference. Q025 and Q033 and S05 acceptance
remain open.
The [daemon process replay](../../crates/tdnsd/tests/forwarding_config.rs)
adds two routed UDP clients. Both peers see the original query before the
second client arrives; neither sees another query after the first client
times out. The first client receives SERVFAIL with the pinned waiting EDE 0,
the second receives the released A answer under its own ID, and a third warm
client receives that A without new peer packets. The matched two-client
capture confirms this same-address schedule. A second daemon replay confirms
separate workers and two queries per peer for clients in different `/32`
views of the same named group. The different-address warm result remains
unmeasured in the original capture.

```sh
cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config s05_forward_002_multi_target_first_success_and_held_failure_match_reference
cargo +1.99.1 test --locked --offline -p tdns-resolver --test multi_target
```
