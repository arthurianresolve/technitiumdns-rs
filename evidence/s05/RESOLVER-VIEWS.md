# S05 concurrent forwarding views

The later [dispatcher review](#dispatcher-review) supersedes the earlier open status for Q010.

`S05-VIEW-001` and `S05-VIEW-002` exercise Q010 with the pinned Advanced
Forwarding app and the original server's recursive reply path. The app ran
through an observing authoritative handler registered on a disposable server.
It selected one UDP forwarder for each of two loopback clients with the same
`lab.example.com` A question. The clients used distinct `/32` groups. The
observer recorded the app's shadow subnet, selected route and absence of
public ECS. Two independent UDP peers recorded the destination, source and
request bytes. Every run held the first peer request until the second
client reached its own peer, then released both replies. The process and
network namespace were fresh for each trial.

[Inputs](resolver-views-inputs.json) · [Paired reference](resolver-views-reference.json) · [Original capture code](../../tools/reference/ResolverViews/Program.cs)

The equal-answer case returned `192.0.2.1` from both peers. The differing
case returned `192.0.2.1` and `192.0.2.2` in both send orders. Every cold
client reply carried RCODE 0, TTL 60, AD clear and CD clear. Each peer
received one cold A request, and the request to each peer carried RD but
no public ECS. The app observer recorded its `/32` shadow subnet and the
intended forwarder. Swapping the peer labels in the equal-answer run was
rejected even though the client answers stayed identical.

The original cache state after both cold replies and a 100 ms settling wait
varied. In the submitted
pair, five of six processes had one of two view entries and one had both.
A warm request to a missing entry reached that view's peer once. The
other warm request used its cached entry. When both entries were present,
both warm reads used cache and peer activity was measured as zero. After
the warm reads, both entries were present. The comparator accepts only
these measured states and requires the warm peer, if any, to belong to
the missing view. A separate complete pair reproduced the invariant
answers, routes, peer attribution and cache relationship. It also showed
different missing views. The raw per-process DNS bytes remain in the
isolated capture directories.

The pinned server source offers a plausible cause for the initial missing
entry. `CacheZone.SetRecords` checks whether `_ecsEntries` is null, assigns
a new dictionary, then inserts the shadow subnet without a lock or atomic
publication. Two first writes to the same cache zone can each assign a
dictionary and leave only one reachable. This is a source-level inference
consistent with the measured variation, not a traced proof of either
write's interleaving. The candidate must retain both view entries when
concurrent writes finish; it must not copy this possible loss. The source
is [CacheZone.cs at the pinned revision](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/Zones/CacheZone.cs#L183-L211).

The Rust forwarding adapter and UDP mock each ran the same three cases
twice in fresh namespaces. Both backends sent one cold A request to each
assigned peer, retained the correct answer per view in both orders, and
made zero warm peer requests through the quiet window. The probe binds
per-view source addresses `127.0.0.21` and `127.0.0.22`, while the original
server used `127.0.0.1`. The comparison keeps this source difference and
the original warm cache variation visible. The adapter probe is separate
from the production daemon's forwarding integration.
[Candidate observations](resolver-spike-forwarding-views.json) · [Adapter code](../../tools/resolver-spike/src/main.rs)

## Production daemon candidate

The opt-in `--forwarding-config` path now loads the S04 policy, selects one
validated concrete UDP or TCP target per active rule, and passes a private
view and route namespace to the project-owned resolver. The resolver also
keys cache and in-flight work by the selected peer and transport. Its active
worker, waiter and cache limits are shared across all route peers. Unsupported
DNSSEC validation, encrypted protocols, hostname/bootstrap peers, multiple
targets and AdGuard upstream files fail before the daemon announces readiness;
these remain S05 implementation gaps.

The fresh-process test `s05_view_001_forwarding_config_sends_overlapping_views_to_distinct_peers`
sent the same unsigned A question from `127.0.0.2` and `127.0.0.3` before
releasing either peer. Each peer observed one correctly attributed request;
both returned the same synthetic A answer. Each client received its own ID,
and both warm repeats made zero peer requests through separate 50 ms windows.
`s05_view_002_forwarding_config_keeps_different_answers_in_both_arrival_orders`
repeated the held-peer sequence with different A answers in both client send
orders. Both cold and warm replies stayed with their selected view. The
same route-only daemon returned SERVFAIL with no answer for a loopback client
outside both configured networks, and neither peer observed a request. The
tests use disposable ports and synthetic config. A later
[matched native-daemon replay](RESOLVER-VIEW-ATOMIC-NATIVE.md) uses the frozen
original question, addresses, order and held-miss schedule in two fresh
process sets. Both Rust views had cold `[1,1]` and warm `[0,0]` peer work in
all three scenarios. Its direct Rust cache metadata remains unobserved.

**Improved-behavior deviation:** the Rust cache serializes admission and
retains both view entries after the concurrent first writes. The pinned
server's paired observation retained only one entry in five of six processes,
with a subsequent warm miss for that view. The possible original first-write
race remains an inference; the packet and cache observations are measured.
The Rust result intentionally avoids losing a valid entry. This difference
is listed in the [deviation register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
The later [matched replay](RESOLVER-VIEW-ATOMIC-NATIVE.md) measured the
functional warm-hit result against the pinned input schedule. Direct Rust
cache state and independent approval remain open.

The reference runner checks the four loaded assembly digests. Its comparator
independently parses the DNS request and reply bytes, requires different
process IDs, bounds the cache variation and rejects four controls. Offline
replay checks the submitted report and the candidate data. These tests
do not establish a reviewed Q010 closure or complete S05. The production
dispatcher now also has the exact-input native replay above; route changes,
validation state and direct cache metadata remain before closure.

```sh
bash tools/reference/capture_resolver_views.sh
bash tools/resolver-spike/run.sh --forwarding-views
PYTHONDONTWRITEBYTECODE=1 python3 tools/reference/verify_evidence.py
```

## Offline review

Codex reviewed Q010 revision 2 on 16 December 2026. The original and
adapter observations above support the two forwarding cases within their
recorded scope. The question stays open for the production dispatcher,
route changes and validation state. No new peer capture was performed.

At [bd6fd4b](https://github.com/arthurianresolve/technitiumdns-rs/commit/bd6fd4bad234a8054f4028de615b9fef5b671dcf)
a disposable first capture with both entries present and zero warm peer
requests passed the comparator but failed its negative test. That test
always cleared the missing-view field, which left a complete cache
unchanged. The [regression test](../../tools/reference/test_compare_resolver_views.py)
now exercises each missing view and the complete cache. For each outcome
it verifies the consistent count, then changes only that count and requires
rejection. The [wire tests](../../tools/reference/test_compare_resolver_reply.py)
also check the owner and class of each view's A answer.

## Dispatcher review

Q010 revision 2 concerns attribution of concurrent cold misses and warm reads. The [dispatcher replay](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49788568475) uses [two independent listeners](../../tools/resolver-spike/src/validation_trials/client/views.rs) and the [workspace policy and dispatcher](../../tools/resolver-spike/src/validation_trials/client/dispatcher.rs). For each of the two answer patterns it tests all four combinations of validation intent and a fifth configuration with peer assignments reversed. Both initiation orders start from empty partitions. Two independent socket tasks use different signing keys. A fresh dispatcher models a replaced configuration. This does not measure a hot reload during a lookup.

The first view must reach the intended socket before the second is polled. Both peers wait at a barrier before either can reply. A merged miss times out. Each trace records the receiving socket, source, RD, CD, DO and absence of public ECS. The test substitutes the other peer's source and destination on a disposable copy and requires rejection. Each validated cold miss uses eight peer questions, including exactly one A. Each nonvalidating miss uses one A. Each warm repeat has zero additional requests over 50 ms. The response ID, address, AD status and record count must also match the view.

The original and the Rust dispatcher both isolate the observed misses. Keep both Rust entries for their valid lifetime in this two-view trial. Reproducing the original's occasional extra warm lookup offers no benefit for isolation. The answer to Q010 is limited to these cases, together with the original and the separate iterative and mock trials above. Reopen for changes to view keys, route selection or cache ownership. Production capacity, reloads with in-flight work and encrypted reuse have separate gates.
