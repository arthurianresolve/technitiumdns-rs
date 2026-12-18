# Original resolver work after caller timeout and disconnect

## UDP timeout with a surviving DoT caller

The paired `S05-SHARING-001` (Q026) encrypted schedule starts one EDNS A
query over UDP, joins the identical query over an authenticated DoT connection
400 ms later, and holds one controlled UDP forwarder reply until after the
first caller's 1,000 ms deadline. The reference runner generates a disposable
localhost certificate, trusts it only inside the isolated capture, and removes
the private key and PFX after the run. [Inputs](resolver-sharing-dot-inputs.json) ·
[Paired reference](resolver-sharing-dot-reference.json)

Independent pinned-server processes `1470711` and `1470754` matched. The UDP
caller received SERVFAIL and EDE 0 with the captured waiting text while the
DoT caller and one resolver task remained pending. The peer saw one query and
no retry in the 50 ms quiet window. The DoT caller then received the A answer
under its own ID before its deadline; a warm UDP query used the same cached
answer without another peer query. The comparator checked the DNS packets,
deadlines, worker observation and peer count and rejected four independent
negative controls. The loaded reference assemblies matched the S00 SHA-256
pins. Raw packet observations remain under `.reference/`.

The Rust daemon replay
`s05_sharing_001_udp_timeout_preserves_joined_dot_caller` uses an in-memory
certificate and controlled loopback peer. It checks the timeout EDE, surviving
DoT reply ID and answer, one peer request and warm cache hit. This schedule
matched the pinned outcomes, so it creates no compatibility deviation. Q026
still needs encrypted disconnect and other transport schedules before review.

## UDP timeout with a surviving DoH2 caller

The paired `S05-SHARING-001` (Q026) DoH2 schedule uses the same held loopback
forwarder and staggered one-second client deadlines. The first caller uses
UDP; the second sends a DNS wire POST over authenticated HTTP/2. The reference
runner checks HTTP status, version and media type before decoding the DNS
response. [Inputs](resolver-sharing-doh2-inputs.json) ·
[Paired reference](resolver-sharing-doh2-reference.json)

Pinned-server processes `1475611` and `1475662` agreed: the first caller
received SERVFAIL with EDE 0 at its deadline while the DoH2 caller and one
resolver task remained pending. The second caller received the A answer under
its own ID; the peer saw one query and no retry, and the warm UDP caller used
the cache. The comparator rejected four controls. An earlier capture attempt
expired its eight-second harness timer while the original HTTPS listener was
starting; its failed observation remains under `.reference/`. Extending only
the DoH2 harness budget to 20 seconds produced the independent paired capture.

The Rust daemon test
`s05_sharing_001_udp_timeout_preserves_joined_doh2_caller` uses the same frozen
input and expected reply fields, a disposable localhost certificate, an HTTP/2
client and a controlled peer. It matches the pinned observable outcomes. This
schedule creates no compatibility deviation. DoH2 reset and other encrypted
cancellation schedules remain unmeasured for Q026.

## Two UDP clients with staggered deadlines

`S05-SHARING-001` (Q026) now has a paired original-server observation for two
UDP clients in one view. Each process started the pinned server with a
1,000 ms client timeout, a 4,000 ms forwarder timeout, one retry, no stale
serving, no prefetch and no DNSSEC validation. A synthetic loopback forwarder
held its A reply. The second client sent the same question 400 ms after the
first. [Inputs](resolver-sharing-inputs.json) · [Paired reference](resolver-sharing-reference.json)

The first client received SERVFAIL with EDE 0, “Waiting for resolver. Please
try again.” Its reply arrived after its own timeout while the second client
was still pending. The server still had one resolver task at that point.
Only one question reached the peer before release. After the peer returned
`192.0.2.2` with TTL 60, the second client received that answer. A third,
warm request received the same answer and sent zero further peer questions
through a 50 ms observation window. The peer also observed zero additional
questions in a 50 ms window after the first timeout and before release.

Two independent server processes (`1021970` and `1022018`) produced the
same normalized packet, worker and peer observations. The comparator decoded
the client and peer packets separately, checked IDs, flags, EDE, address,
TTL and timing classes, and rejected four controls: a changed timeout reply,
a changed surviving answer, a removed pending-worker observation and a
reused process. The raw packets and timings remain under `.reference/`.
The runner checked the pinned source revisions, loaded assembly SHA-256 values
and isolated network namespace before the comparison.
An independent run with the pinned `DnsServerCore` digest replaced by zeroes
exited before emitting a capture and reported `Reference assembly digest
mismatch: DnsServerCore`.

The original [resolver task entry](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5000-L5023)
and [per-client wait](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5067-L5083)
are consistent with the measured behavior. The packet and task observations
do not directly prove when the second request entered `RecursiveResolveAsync`;
its admission to the shared task is an inference. The standalone Rust worker trial
also retains work when its first waiter expires, but its caller deadline is a
typed error and its Hickory backend may retry the held UDP query. The daemon
replays below cover client wire, staggered deadlines and capacity admission.
Encrypted disconnects and the server-side point of FIN consumption remain
unverified.

## Sole TCP client disconnects while upstream is held

`S05-SHARING-002` closes the only client socket after the original server has
sent its forwarded question but before the synthetic peer answers. After a
measured delay exceeding the 1,000 ms client timeout, the server still had one
resolver task. The peer saw one question and no additional request during the
following 50 ms quiet window. The peer then returned `192.0.2.2` with TTL 60.
The task left the server's registry. A later UDP client received that address
from cache with zero additional peer requests.
[Inputs](resolver-disconnect-inputs.json) · [Paired reference](resolver-disconnect-reference.json)

Independent processes `1026513` and `1026616` produced the same normalized TCP
request, peer exchange, task state and warm UDP reply. The comparator rejected
five controls: a changed TCP request, an early worker observation, absent
surviving task, changed warm A answer and reused process. The raw TCP and UDP
packets remain under `.reference/`. The captured socket close is a client-side
action; the exact point at which the server consumed its FIN was not observed.

The original [TCP request dispatch](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L2242-L2312)
starts processing independently of the connection's read loop. The standalone
Rust worker trial cancels a held backend lookup after its last synthetic
ticket leaves. The existing integrated Rust daemon replay checks a lone TCP
disconnect and later warm UDP hit, but cannot observe when the server consumes
the FIN. Q026 and the S05 resolver decision remain open.

## TCP disconnect with a surviving UDP caller

The paired `S05-SHARING-002` shared-disconnect schedule starts a TCP lookup,
joins a UDP caller on the same EDNS A question, then closes the TCP socket
while the synthetic peer holds its answer. The pinned server retained one
resolver task; the UDP caller was still pending and the peer had seen only
one question. When the peer returned `192.0.2.83` with TTL 60, that caller
received its own ID and answer before its 1,000 ms deadline. A later warm
request received the same address with zero extra peer questions through the
50 ms quiet window. [Inputs](resolver-shared-disconnect-inputs.json) ·
[Paired reference](resolver-shared-disconnect-reference.json)

Independent isolated processes `1450350` and `1450395` matched. The
comparator rejected six controls, including removing the pending survivor,
removing the worker, changing either answer and reusing a process. The
original lone-disconnect report was reproduced byte for byte after the
runner change. The Rust daemon replay
`s05_sharing_002_daemon_tcp_disconnect_preserves_joined_udp_caller` confirms
one peer request, the surviving UDP response ID and answer, its deadline,
and a warm hit. The tests record the client-side close but cannot establish
the exact instant at which either server consumed the TCP FIN. The stale
schedules below cover eligibility; encrypted transport remains open.
The first reference build failed because new C# local names shadowed locals
in the existing branch; the corrected build produced the paired capture.
Rerunning the frozen lone-disconnect capture also exposed an error-message
mismatch in a shared comparator negative control. The corrected comparator
rejected that control and reproduced the frozen report byte for byte.

## DoT disconnect with a surviving UDP caller

The paired `S05-SHARING-002` (Q026) schedule sends an EDNS A request through
an authenticated DoT connection and holds the controlled UDP peer answer. A
UDP caller joins the same request, then the DoT client closes its underlying
socket before the peer is released. The isolated runner uses a disposable
localhost certificate and removes its private key and PFX after capture.
[Inputs](resolver-shared-disconnect-dot-inputs.json) ·
[Paired reference](resolver-shared-disconnect-dot-reference.json)

Pinned-server processes `1472733` and `1472780` agreed: the UDP caller and one
resolver task remained pending after the DoT socket closed, only one peer query
was observed, and the UDP caller received the released A answer under its own
ID before its deadline. A warm UDP query used the cached answer with no new
peer request in the 50 ms quiet window. The comparator rejected six controls.
The `tcp_query` field in the normalized report names the DNS-over-TCP frame
carried inside TLS; the raw DoT record and certificate stay outside Git.

The Rust daemon test
`s05_sharing_002_dot_disconnect_preserves_joined_udp_caller` exercises the
same client-side close, survivor, peer and warm cache sequence with a controlled
loopback peer. It matches the pinned observable outcomes. Neither test proves
the exact instant at which the server consumed the encrypted socket close.
This schedule creates no compatibility deviation; Q026 remains open for other
encrypted transports and cancellation schedules.

## Both UDP callers expire before the peer answers

`S05-SHARING-002` now has a second paired original-server schedule. Two UDP
clients sent the same EDNS A query 400 ms apart with separate 1,000 ms client
deadlines. The synthetic peer held the first and only forwarded question until
both clients received SERVFAIL, EDE 0 and the original waiting text. At each
client's reply, including after both had expired, the server still had one
resolver task. A 50 ms peer window before release contained no additional
question. After the peer returned `192.0.2.2` with TTL 60, a third client got
the cached answer with no further peer request in the post-release 50 ms
window. [Inputs](resolver-all-expired-inputs.json) ·
[Paired reference](resolver-all-expired-reference.json)

Independent isolated processes `1433905` and `1433953` had identical normalized
outcomes and loaded assembly hashes. The comparator rejected five controls:
altered timeout reply, changed warm answer, missing worker at the first reply,
missing worker after both replies and reused process. The previous
`S05-SHARING-001` report was reproduced byte for byte with the extended
runner. Raw packets and per-client timings remain outside Git under
`.reference/resolver-all-expired-runs/`.

The Rust daemon replay
`s05_sharing_002_daemon_all_expired_callers_still_warm_cache`
uses these pinned inputs and expected responses. Its first run failed at a
test name comparison because the fixture name lacked a trailing DNS root dot;
the corrected query construction passed. The replay checks each timeout
response and ID, late cache answer and zero extra peer traffic. It cannot
observe the daemon's internal worker registry, so that part of the original
observation remains unmatched. The recovery, disconnect and stale schedules
below address cleanup, cancellation effects and stale eligibility. Encrypted
transports remain open.

## Worker cleanup and a distinct lookup after recovery

The paired `S05-SHARING-002` recovery schedule extends the same two expired
UDP callers with a direct observation of the original server's task registry.
After the late controlled peer answer, its shared worker left the registry.
The first name stayed warm with zero further peer questions. A query for
`recovered.lab.example.com` then reached the synthetic peer once and returned
`192.0.2.3` with its own client ID; a final 50 ms peer window had no extra
requests. [Inputs](resolver-all-expired-recovery-inputs.json) ·
[Paired reference](resolver-all-expired-recovery-reference.json)

Processes `1436291` and `1436340` matched with the pinned loaded assembly
digests and isolated network namespaces. Eight controls were rejected,
including removal of worker cleanup, changing the fresh answer and removing
the fresh peer request. The earlier sharing and all-expired reports were
reproduced byte for byte after the runner extension. Raw packets remain under
`.reference/`. The Rust daemon replay
`s05_sharing_002_daemon_releases_capacity_for_fresh_lookup_after_all_expire`
uses one active resolver slot, verifies both timeout replies and the warm
answer, then checks that the distinct query reaches the peer and returns the
pinned fresh answer. The daemon test infers released capacity from that peer
request; it does not inspect the internal task registry. The later paired
schedules address cancellation effects and stale eligibility; encrypted
transport behavior remains open.

The first offline verifier run after this extension failed because the shared
`question()` comparator helper's signature had changed, breaking the
disconnected-work checker. Restoring its original input form corrected the
helper; the full verifier then passed 78 tests.

## Two staggered callers with an eligible stale answer

The paired `S05-SHARING-001` stale-sharing schedule primed a one-second A
answer, observed its transition from fresh to stale through the original
cache query API, and held the first refresh at a synthetic peer. A second
client joined 250 ms later. Each received the old `192.0.2.1` with TTL 30,
EDE 3 and its own transaction ID after its own 600 ms stale wait. The
second caller and the shared worker remained pending when the first reply
arrived; the worker remained after both stale replies. Only one refresh
question reached the peer. Once the peer returned `192.0.2.2` with TTL 20,
the worker left the registry and a warm read returned the new address with
no EDE or further peer request. [Inputs](resolver-stale-sharing-inputs.json) ·
[Paired reference](resolver-stale-sharing-reference.json)

Processes `1460598` and `1460701` matched with pinned loaded assembly hashes
and isolated namespaces. The comparator rejected six controls, including
changes to either stale answer, the refreshed peer answer, the warm answer
and worker state. The Rust daemon replay
`s05_sharing_001_daemon_staggered_callers_get_stale_while_one_refresh_continues`
passed four fresh runs with the same client IDs, answers, TTL, EDE and peer
count. It waits 1.1 seconds for the one-second prime TTL; unlike the original
capture, it cannot inspect cache eligibility or the internal worker registry
directly. The ineligible control below completes the concurrent stale
eligibility comparison. Q026 remains open for encrypted transports. Q027
still requires its separate signed and failure-path reconciliation.

## Two staggered callers after stale eligibility ends

The paired `S05-SHARING-001` ineligible-stale schedule primed the same
one-second A answer with a ten-second stale window. The original cache query
API confirmed that both fresh and stale reads had become ineligible before
the clients sent their requests. The synthetic peer held the refresh past
both 600 ms stale waits. Both callers and one resolver task remained pending;
one peer question had been observed. After the peer returned `192.0.2.2`,
each client received that fresh answer with TTL 20, no EDE, and its own ID.
The worker left the registry, and a warm read sent no new peer question.
[Inputs](resolver-stale-sharing-ineligible-inputs.json) ·
[Paired reference](resolver-stale-sharing-ineligible-reference.json)

Processes `1465458` and `1465548` matched in isolated namespaces with pinned
loaded assembly digests. Six controls were rejected, including a changed
answer for either caller, a missing pending worker and a changed peer reply.
The earlier eligible-stale report reproduced byte for byte with the extended
runner. The Rust daemon replay
`s05_sharing_001_daemon_ineligible_stale_callers_wait_for_one_fresh_reply`
passed three fresh runs; it waits 11.1 seconds to cross the one-second prime
TTL and ten-second stale window, then checks that neither caller receives an
early reply and that both get the fresh peer answer. It cannot inspect
internal cache eligibility or worker count directly. The first new reference
build failed on C# definite assignment; a subsequent capture stopped at an
insufficient three-second cache-transition bound. Those failed runs remain
under ignored `.reference/`; the corrected 15-second bound produced the
paired observation. Q026 and S05 remain open for encrypted transport and
the remaining integration review.

## Rust candidate: bounded unsigned A sharing

The production [UDP forwarder](../../crates/tdns-resolver/src/lib.rs) now
shares in-flight, unsigned A queries within one namespace when their complete
query wire differs only in the DNS transaction ID. The worker has a separate
four-second deadline, matching the reference trial's configured forwarder
timeout. Each caller retains its own deadline and waiter permit. Distinct
work uses one active slot or one of 50 queue positions per active slot; a
warm A cache hit bypasses both limits. The [work admission trial](RESOLVER-ADMISSION.md#rust-candidate-work-admission)
checks a full queue and a worker that starts after both callers time out.
The [wire rebinder](../../crates/tdns-wire/src/datagram.rs)
checks both complete requests and the correlated unsigned response before
assigning the surviving caller's ID.

In `s05_sharing_001_later_caller_gets_one_shared_answer_after_first_times_out`,
the first caller timed out at 250 ms, the controlled peer observed one query
and no retry during a further 50 ms hold, the later caller received its own
ID and the peer's answer, and a warm third caller caused no new peer query.
`s05_admission_001_warm_view_bypasses_a_full_waiter_limit` first filled a
view-one cache entry, then held a view-two miss with the sole waiter permit.
The view-one warm query succeeded and a view-three cold query returned `Busy`.
`capped_ecs_inputs_that_share_upstream_prefix_keep_distinct_flights` sent
two different `/25` client ECS inputs that both became the same outbound
`/24`. The peer observed two requests, and each client received its own ID
and `/25` public ECS source. Keying the already-capped upstream query would
have incorrectly joined them.
The TCP fallback regression now confirms that the first caller can time out
while the worker retains the upstream socket, and that the socket closes at
the separate four-second worker deadline. The daemon process test
`s05_sharing_001_daemon_udp_timeout_then_tcp_client_gets_shared_answer`
starts the actual `tdnsd` binary with a controlled loopback peer. Its first
UDP client received SERVFAIL at its three-second deadline while one upstream
query remained held. A TCP client that arrived one second later received the
released A answer under its own ID, and a subsequent UDP client hit the warm
cache without another peer query. The test observed zero peer retries during
the 50 ms interval after the first timeout. This is a Rust client-wire trial;
the pinned C# cross-transport case has not been captured.
The companion daemon process test
`s05_sharing_002_daemon_tcp_disconnect_keeps_worker_for_later_udp_cache_hit`
closed the only TCP client socket after observing the upstream query. The
held worker made no additional peer attempt during a 50 ms check after a
1,200 ms delay. After the controlled peer released the A answer, a new UDP
client received that answer under its own ID from cache with no further
peer request. This reproduces the pinned disconnect ordering with the Rust
daemon; it does not instrument the exact moment `tdnsd` consumed the FIN.
The [one-second daemon replay](RESOLVER-ADMISSION.md#rust-candidate-work-admission)
also compares staggered UDP and TCP waiters against the pinned Q025 EDE
fields. All three callers expire independently while one peer lookup remains
in flight; a later controlled reply fills the warm cache. The companion
combined trial exercises same-key UDP and TCP waiters with all 50 distinct
work positions full, then drains the work and retries the excluded name.
The resolver test `s05_sharing_002_expired_worker_releases_capacity_for_fresh_lookup`
let its only caller expire, withheld every peer answer until after the
four-second worker budget, then observed a new upstream query for the same
name under a new ID. It sent the old answer to the old source socket and
verified that only the fresh answer completed and entered cache. The test
does not prove the old datagram was delivered to the new socket; the separate
wrong-ID injection below tests that receive path directly.

**Conservative compatibility choice:** the Rust worker requires exact query
wire identity apart from ID and exact namespace identity. This prevents a
reply fetched for one EDNS shape or policy view from being delivered to
another. The pinned trials establish sharing for one matching A query in one
view; they do not establish the original server's behavior when EDNS fields or
views differ. If later observations show broader original sharing, this
restriction is an intentional safety improvement and must remain visible as
a compatibility deviation. The Rust library now distinguishes
`ClientWaitTimedOut` from peer and worker timeouts. Its daemon maps that
caller-wait outcome to SERVFAIL with EDE 0 and the pinned text for EDNS
clients. The real daemon UDP-to-TCP sharing test checks that packet, the
surviving answer and the warm zero-peer read. Plain clients receive no OPT;
ordinary resolver failures receive no waiting diagnostic. The candidate
tests read the code and text from the frozen reference record rather than
from Rust output. The earlier daemon process test used a plain query, so no
pre-change EDNS failure packet was retained for this correction. The current
candidate has a configurable client deadline; the one-second Q025 packet
schedule is covered by the linked admission trials. Cross-view sharing,
other EDNS shapes and full Q025/Q026 closure remain open.

**Intentional robustness improvement:** after sending a UDP query, the Rust
forwarder ignores a well-formed reply that does not match that transaction
and continues waiting under the same worker deadline. The regression
`stale_udp_transaction_is_ignored_until_the_fresh_answer_arrives` injected a
reply with the preceding ID, observed that the lookup remained pending, then
delivered the current reply and verified its ID and cache admission. Before
this change the first stray reply ended the Rust lookup as `InvalidResponse`.
The standalone backend trials observed late reply rejection after source-port
reuse. The [paired pinned-server injection](RESOLVER-UDP-LATE.md) now measures
the active-query wrong-ID boundary: the original returns early SERVFAIL with
EDE 0 and 13 and caches a ten-second failure, whereas Rust waits for the
correlated reply. This remains an intentional resilience improvement pending
independent adjudication. The controlled injection does not recreate an older
transaction or source-port reuse. Malformed correlated replies still fail
decoding.

The UDP receive boundary now checks the two-byte transaction ID before DNS
decoding. A malformed packet with another ID, or one too short to carry an ID,
is ignored under the original worker deadline; a malformed packet with the
current ID still fails decoding and cannot enter cache. In the new
`malformed_late_udp_transaction_does_not_end_current_lookup` regression, the
old code failed at the pending-lookup assertion after receiving a malformed
old-ID packet. With the correction, the lookup remained pending through that
packet and a one-byte packet, then accepted the current reply and cached it.
The correlated-malformed negative control returned `InvalidMessage` and left
the cache empty. This is the pending `S05-UDP-STALE-MALFORMED` robustness
deviation in the [register](../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv).
The prechange test ran against revision `39f2dc5` with the new test still
unstaged; no immutable failure log or paired run IDs were retained, so that
reproduction-link requirement remains open.
The [paired pinned-server injection](RESOLVER-UDP-LATE.md) also sent a
three-byte packet with the preceding ID followed by a one-byte packet. The
original held its client lookup until the correlated answer, then returned and
cached the fresh A record without extra peer work. This measured schedule
matches the Rust correction; wider late-packet schedules and independent
review remain open under `S05-SHARING-002` (Q026).

## Multi-target candidate sharing

The [multi-target resolver trial](../../crates/tdns-resolver/tests/multi_target.rs)
now joins exact unsigned A requests for the same ordered target set into one
route-wide worker. The worker keeps its four-second budget when its first or
only caller times out; a later client receives its own transaction ID, and a
warm read sends zero new peer packets. Routes with one common peer but
different remaining targets start separate work. The candidate consumes one
waiter per client, rather than one waiter per target. A
[fresh-daemon routed trial](../../crates/tdnsd/tests/forwarding_config.rs)
also observes the first UDP client's pinned waiting EDE, the later client's
held A answer under a new ID, and a warm third read with zero peer packets.
The [pinned two-client multi-target capture](RESOLVER-MULTI-TARGET-SHARING.md)
confirms one worker and one query per peer for same-address clients, and two
workers and two queries per peer for clients in distinct private `/32` views.
It also confirms the same-address warm answer without new peer traffic.
Q025 and Q026 remain open for other admission, EDNS, transport and cancellation
schedules; the different-address warm state is missing evidence.

```sh
bash tools/reference/capture_resolver_reply.sh --sharing
bash tools/reference/capture_resolver_reply.sh --sharing-dot
bash tools/reference/capture_resolver_reply.sh --sharing-doh2
bash tools/reference/capture_resolver_reply.sh --all-expired
bash tools/reference/capture_resolver_reply.sh --all-expired-recovery
bash tools/reference/capture_resolver_reply.sh --disconnect
bash tools/reference/capture_resolver_reply.sh --shared-disconnect
bash tools/reference/capture_resolver_reply.sh --shared-disconnect-dot
bash tools/reference/capture_resolver_reply.sh --stale-sharing
bash tools/reference/capture_resolver_reply.sh --stale-sharing-ineligible
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdnsd --test resolver_encrypted_sharing --locked --offline
```

## Dispatched client replay

The [Rust replay](../../tools/resolver-spike/src/validation_trials/sharing.rs) uses the workspace TCP and UDP listeners on the same address, the production dispatcher, a single forwarding worker with two waiter slots and a separate two-entry cache. The test clock does not advance between publication and the immediate warm read. The ingress deadline leaves time to encode the resolver's timeout reply. Each caller has its own one-second resolver budget. A retained fill still occupies its worker slot and remains subject to the four-second worker deadline. Direct lookup cancellation and the default worker behaviour stay unchanged.

Setting the high-level attempt count to one [still yielded three datagrams](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49789850849) during each held exchange. The [pinned UDP stream](https://github.com/hickory-dns/hickory-dns/blob/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa/crates/net/src/udp/udp_client_stream.rs#L77-L96) has its own retransmission interval. The test route now sets that interval to its worker budget. No other route receives this override.

The [corrected run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49790219293) compares the replies to the original records with an [independent decoder](../../tools/reference/compare_sharing_clients.py). In both cases the peer received one question before release and zero additional requests through the final quiet window. The UDP case reached two waiters. After the first caller received SERVFAIL and EDE 0, the other client still held its slot. It received the released answer before its deadline. The TCP case reached one waiter. After the client closed and the resolver deadline elapsed, the worker was still present with zero waiters. Both workers completed, released their slots and populated the cache. The next UDP lookup returned the replacement address with TTL 60.

This tests a client-side close. It does not timestamp the server's receipt of FIN. Q026 still needs the combined stale and staggered-deadline variants and independent cancellation and recovery checks on the integrated path. The earlier cancellation-only experiment remains useful for callers that do not opt into cache filling.

```sh
bash tools/resolver-spike/run.sh --sharing-clients
```
