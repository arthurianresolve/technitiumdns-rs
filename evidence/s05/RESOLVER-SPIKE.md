# S05 resolver decision spike

> Historical observations. The [S05 exit review](EXIT.md) records the subsequent daemon results and remaining limits.

The [client comparison and component decision](RESOLVER-CLIENTS.md) supersedes the pending selection notes in the individual experiments below. The unwrapped results remain the regression baseline. The live comparison uses the workspace dispatcher and a separate, bounded validation context per trial partition.

The standalone probe compares a Hickory `Recursor` with a UDP mock against
the same loopback authority fixtures. It uses a separate Cargo workspace
and lockfile. Both backends run in fresh Linux network namespaces whose
only active interface is loopback. Resolver, net and proto are all pinned
to Hickory 0.26.4 at `12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa`. The probe
uses the `recursor` and `tokio` features. The Hickory crates and `once_cell`
declare MIT or Apache-2.0 licensing. The standalone build enables
`once_cell/std` to resolve the critical-section link failure seen with the
minimal dependency graph. Its locked build and Clippy passed on Rust
1.99.1. `cargo-audit` 0.23.0 passed with warnings denied for the standalone
lockfile. [Hickory release](https://github.com/hickory-dns/hickory-dns/releases/tag/v0.26.4) · [Connection provider source](https://github.com/hickory-dns/hickory-dns/blob/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa/crates/resolver/src/connection_provider.rs)

Two isolated runs produced the same normalized result. The run directory
contains the compiler identity, hashes of the source and binary, and peer
logs with DNS IDs and UDP ports. The runner compares each pair with the
stored adapter observations and retains the run if they differ.
[Observations](resolver-spike-observations.json)

| Trial | Hickory | Mock |
| --- | --- | --- |
| Two simultaneous views with equal responses | Each peer received three NS questions and one A question from its assigned source. Both callers were waiting before release. | Each peer received one A question from its assigned source. Both callers were waiting before release. |
| Two views with different responses in both arrival orders | Each view returned its peer's address. The peer-swap control failed. | Each view returned its peer's address. The peer-swap control failed. |
| Warm repeat for each view scenario | The answer remained specific to its view. Both peers observed zero requests through the warm operation and the following 50 ms. | Same. |
| Solitary caller expired with its reply held | The peer received two A attempts with the same DNS transaction ID before expiry. The last UDP port was reusable before the late reply. A new lookup reached the peer and returned the replacement address. | The peer received one A attempt. The port was reusable before the late reply. A new lookup reached the peer and returned the replacement address. |
| Two callers in one view with distinct deadlines | The two A attempts belonged to one transaction. The 750 ms caller expired. The 3 s caller received the held answer on the surviving socket. | Each caller opened its own transaction. The short caller expired, and the long caller received the held answer on its own socket. |
| Third caller arrives after the creator expires | The surviving waiter was still pending when the new caller opened a second transaction for the same view and question. Both received their transaction's answer. | The third caller opened its own transaction while the second caller was pending. Both received their transaction's answer. |

The view probe binds Hickory's outbound UDP source through a custom
`ConnectionProvider`. The two destination peers independently record the
sender address and their own receiving address. The same unsigned A
question goes to both peers. The observer holds the first A response until
the other peer receives its own question. On a disposable copy of each
trace, swapping the destination labels trips the source-to-peer check even
when answer data is equal. The provider also confines the probe to its
configured loopback peer and UDP. This measures separate recursor instances
per view. [Q010 design](../../technitiumdns-rs/Technitium-Rust-Architecture.md#checks-across-dns-components)

A separate forwarding profile repeats the equal and differing answers in
both orders against the pinned app and original server. The original held
both cold misses at different peers. Its cache held one or both view entries
after the concurrent replies, and a missing entry caused one warm request
to that view's peer. Hickory forwarding and the mock each retained both
warm answers without peer traffic. The original cache variation and source
address difference remain open compatibility findings.
[Paired view evidence](RESOLVER-VIEWS.md)

The initial cancellation fixture stopped reading after the first held A
question. A retransmission carrying the old DNS ID then sat in the peer
queue and the harness misidentified it as recovery traffic. The corrected
fixture observes attempts through the caller deadline and keeps a separate
50 ms arrival window before it releases the late reply. Neither backend had
peer arrivals in that window. Both rebound sockets received the late packet,
and the next cache read required a new A request and returned `192.0.2.2`.
The same-view trial verifies the second future was polled before the first
deadline, and the peer holds all replies until the short caller expires.

After the creator expired, the peer observed a distinct A transaction from
the third Hickory caller before releasing the surviving waiter's socket.
The waiter received `192.0.2.2` and the late caller received `192.0.2.3`.
This fits the pinned pool's creator-owned map entry. Its drop guard removes
the entry when the creator exits, while an existing waiter can still hold
the shared future. The worker-owned trial below exercises that gap.
[Pinned pool code](https://github.com/hickory-dns/hickory-dns/blob/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa/crates/resolver/src/name_server_pool.rs#L164-L197)

## Worker-owned lookup and admission

The probe runs both adapters through the same bounded worker registry. A
key covers the immutable view and DNS question. The probe allows one active
worker and two total waiters. Caller deadlines and the worker budget start
at their respective admissions. Cancelling the last waiter signals the
worker and retains its capacity slot until its backend future is dropped.
Completed results can outlive their registry entry. A departing waiter
checks the reply channel's identity before changing the current entry for
the same key. [Worker implementation](../../tools/resolver-spike/src/worker.rs)

| Trial | Observed on both adapters |
| --- | --- |
| Late join after the initiating caller expires | The surviving waiter kept the worker active. The late caller joined it, and both received `192.0.2.2` from one DNS transaction. The original slot and both waiter slots were released on completion. |
| Distinct work and excess waiters at capacity | A different name and a different view were refused at the worker limit. An excess same-view waiter was refused at the waiter limit. The earlier excluded view reached its own peer after the slot was released. The verifier rejected an injected occupied slot in a copy of the cleanup record. |
| All waiters leave | The first departure left the worker active. After the last departure, both another join and independent work were refused while cleanup was pending. The port became reusable after cleanup. The rebound socket received the old reply, and the next lookup required a new peer request. |
| Worker budget expires with caller time left | The worker expired after its 350 ms budget. A replacement for the same key started before the old waiter read its terminal error. Reading that error left the replacement and its waiter active. A worker admitted with a zero budget sent zero requests. |
| Warm view while the worker slot is occupied | The admission check refused the warm request while the cold worker held the slot. Before and after saturation, the same backend cache entry answered the view with zero peer requests during the lookup and 50 ms quiet window. |

The worker registry accounts for one backend lookup as one worker even
when Hickory retransmits. The peer recorded two A attempts with the same
DNS transaction ID for the held late-join trial. The mock sent one A
attempt. The normalized report preserves both counts separately from the
admission peaks. These results cover parts of Q025 and Q026 at the adapter
boundary. [Worker observations](resolver-spike-observations.json#L492)

The [paired original capacity capture](RESOLVER-ADMISSION.md) fills one active
worker and 50 queued misses. Its next distinct key receives no reply, while
a warm hit and a local authoritative answer bypass admission. Same-key UDP
and TCP callers each wait through their own timeout without adding a task.
The standalone worker's immediate distinct-key refusal is an open
compatibility difference.
The [cross-view capacity capture](RESOLVER-VIEW-ADMISSION.md) shows that the
original server also drops a same-name request from a different selected
view when this queue is full, regardless of which view filled it. After
drain, its retry reaches the excluded view's peer and returns its distinct
answer. A same-view TCP caller closed before its timeout while the task map
and queue stayed full past that deadline in both arrangements.

The separate [`--admission` profile](../../tools/resolver-spike/src/admission_trials.rs)
enables one active worker and 50 queued keys in the project-owned wrapper.
It retains a queued or active lookup after its last caller leaves, as the
original capacity captures did. Hickory and the mock each ran with view 0
and view 1 as the queue owner. All four trials reached 51 registry entries,
one active worker and 50 queued keys; the excluded view and another distinct
name were rejected without occupying a slot. A same-key waiter joined at
capacity, an excess waiter was rejected, and the task stayed present after
the held caller left. Draining all 50 questions released the queue; the
excluded view's retry reached its own peer and returned its distinct answer.
The independent [comparison](../../tools/resolver-spike/check_admission.py)
matched the pinned capacity, route, drain and retry fields and rejected three
altered reports. [Candidate observations](resolver-spike-admission.json)

The wrapper reports typed limit failures. The original server's full-queue
UDP request produced no reply. This wire-level difference remains open, as
do local and warm lookup behavior under this profile and all-waiter
cancellation. Q025 and resolver selection remain pending.

```sh
bash tools/resolver-spike/run.sh --admission
python3 -B tools/resolver-spike/check_admission.py
```

## Cache-first admission and retained refresh

This trial disables the adapter response cache and uses a bounded cache of
positive A answers at the worker boundary. The cache and worker registry
share one lock for lookup, publication and slot release. A stale hit can
retain one background refresh under the same worker limit. Cache time
advances explicitly while peer delivery is controlled independently.
[Cache implementation](../../tools/resolver-spike/src/cache.rs) · [Trial code](../../tools/resolver-spike/src/cache_trials.rs)

| Trial | Observed on both adapters |
| --- | --- |
| Cache hits at capacity | One cold worker and its waiter stayed active. A different cold key was refused. The warm view returned its own `192.0.2.3` with TTL 57 from an initial TTL of 60. At expiry the same view got stale TTL 30 with its refresh deferred. Both hits left admission counters unchanged and sent zero requests to the warm view's peer through their quiet windows. |
| Late success after a stale response | At time 2, the stale answer started one refresh. A second stale read reused that worker and there were zero caller waiters. The peer released `192.0.2.2` with TTL 20 at time 4. The cache published generation 2 with expiry 24. At time 5 the next read returned the new address with TTL 19 and zero peer requests. Substituting the old stale response failed the refresh check. |
| Early SERVFAIL and stale limit | An upstream SERVFAIL at time 2 kept generation 1 and expiry 2, with retry eligible at time 7. A read at time 3 returned stale with TTL 4 and zero peer requests. At the stale limit, time 12, the caller waited for the peer and received a fresh answer. |

The probe encoded and decoded the stale wire response with TTL 30, AD
clear and EDE 3 when the client had EDNS. A client without EDNS received
the stale answer without EDE. The fixture uses unsigned positive answers
and an immediate stale policy. The separate `--stale` profile tests a bounded
freshness wait and cache replacement against the original server's A,
NXDOMAIN and NODATA results. [Stale wait evidence](RESOLVER-STALE.md#rust-candidate-comparison) · [RFC 8767 §4](https://www.rfc-editor.org/rfc/rfc8767.html#section-4) · [RFC 8914 §4.4](https://www.rfc-editor.org/rfc/rfc8914.html#section-4.4) · [Observations](resolver-spike-observations.json#L2)

## Local answers and conditional UDP forwarding

The probe injects a synthetic local answer and a conditional suffix rule
ahead of either backend. The Hickory path uses a `Recursor` for iteration and
a `Resolver` built from an explicit single-peer `ResolverConfig` for each
forwarder. The same loopback-only `ConnectionProvider` restricts both paths
to the configured destination, transport and source address. The mock uses
the same question, rule and peers. [Trial](../../tools/resolver-spike/src/route_trials.rs)

| Trial | Observed result |
| --- | --- |
| Configured suffix does not match | Both adapters reached `127.0.0.11` from `127.0.0.21` with RD clear. Hickory asked three NS questions and one A question. The mock asked one A question. Both returned `192.0.2.1`. |
| Change only the suffix to match | Both adapters sent one A question to `127.0.0.12` from `127.0.0.22` with RD set. The answer stayed `192.0.2.1`. The observer rejected the default peer as the expected forwarder for that same answer. |
| Change only the matching rule's route | Both adapters sent one RD-set A question to the new forwarder at `127.0.0.11` and returned `192.0.2.2`. The old forwarder still held its distinct `192.0.2.1` result. |
| Local answer over a warm forwarded answer | Both adapters returned the injected `192.0.2.3`. Removing the local answer revealed the previous forwarder cache hit. Neither peer received a request during either lookup or the following 50 ms. |

The peer verified that the requests carried no public ECS. Two isolated runs
matched the extended report and preserved every earlier observation. The
local branch is a test seam for a complete answer. The trial leaves native
authority, the local path at worker capacity and the Q033 encrypted transport
and DNSSEC cases for separate verification.
[Observations](resolver-spike-observations.json)

## Forwarding cancellation and worker ownership

The forwarding adapters repeated parts of Q025 and Q026 over UDP. The peer
required RD and the configured client source for each lookup. It rejected public
ECS. Tests use synthetic waiters and isolated loopback peers.

| Trial | Observed result |
| --- | --- |
| Solitary lookup expires (`S05-SHARING-002`) | Before the 750 ms caller deadline, Hickory sent three attempts for one DNS transaction. The mock sent one. Both peers observed zero arrivals during the following 50 ms. The last source port was reusable before the late reply. A fresh lookup reached the same peer and stayed pending while the rebound socket received the old `192.0.2.1` reply. Only the fresh transaction's own reply completed the lookup with `192.0.2.2`. The iterative comparison now exercises the same ordering. |
| One caller expires, later caller joins (`S05-SHARING-001`) | In both backends the wrapper retained one worker and the remaining waiter. The later caller joined it. Hickory's three UDP attempts used one DNS transaction, and the mock sent one attempt. Both waiters received `192.0.2.2`. The recovered slot admitted a lookup in the other view. The admission controls rejected a second worker, an excess waiter and an injected leaked worker slot. |
| All waiters leave (`S05-SHARING-002`) | Dropping the first ticket left the worker active. After the second ticket left, the wrapper kept its slot until cancellation cleanup and refused new work during that interval. Both trials ended with zero workers and waiters and one recorded cancellation. Both released the observed source port, received the old reply on the rebound socket and sent a fresh upstream request. |

The two independent runs reproduced the typed [observations](resolver-spike-observations.json).
Caller deadlines, UDP attempts, worker slots and source-port reuse are separate
measurements. The next comparison needs actual client disconnects and encrypted
connections, including connection-level cancellation and reuse.
[Paired original caller-timeout and TCP-disconnect observations](RESOLVER-SHARING.md)

## Forwarded outcome and diagnostic preservation

Each unsigned reply from the controlled peer offered EDE code 0. The probe
read the actual lookup result and counted peer requests through an additional
50 ms quiet window. The tests distinguish a missing EDE from the numeric code
zero, and absent AD metadata on an error from a clear AD flag on a message.
[Trial](../../tools/resolver-spike/src/outcome_trials.rs)

| Outcome | Hickory `Resolver` | Mock |
| --- | --- | --- |
| Positive A | One cold request returned the A address with EDE 0. The repeated lookup returned the same address with zero requests and no EDE. | One cold request and zero repeat requests. Both replies kept EDE 0. |
| NXDOMAIN and NODATA | One request for each cold lookup. The typed no-records error retained RCODE and the 40-second negative TTL. Repeat lookups generated zero requests. The error had no EDE or AD field. | Each lookup reached the peer and retained EDE 0 and the negative SOA in the response message. |
| NXDOMAIN expiry | The two-second negative entry answered a repeat without peer traffic. After expiry the next lookup reached the peer and returned the replacement A record. | The repeat and the post-expiry lookup both reached the peer. The mock caches positive answers only. |
| SERVFAIL and recovery | Three requests per failed lookup. The typed RCODE error retained SERVFAIL and exposed no EDE or AD field. The next lookup reached the peer and returned the replacement A record with EDE 0. | One request per failed lookup, with EDE 0 in the response. The next lookup also reached the peer and returned the replacement answer. |

The tested Hickory path loses upstream diagnostics at two boundaries. The pool
reduces negative and failed replies to typed errors. The response cache removes
EDNS when storing positive replies. Keep this capability open until a tested
adapter can implement the required diagnostic policy. The fixture measures
unsigned upstream EDE propagation and ordinary negative expiry. Live DNSSEC
proof validation and [stale negative replacement](RESOLVER-STALE.md) have separate trials.
[Typed observations](resolver-spike-observations.json) · [Pinned error conversion](https://github.com/hickory-dns/hickory-dns/blob/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa/crates/net/src/error.rs#L510-L580) · [Pinned cache insertion](https://github.com/hickory-dns/hickory-dns/blob/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa/crates/resolver/src/cache.rs#L63-L87)

Restoring the mock's prior unconditional cache write in an isolated build
made `nxdomain_expiry` recovery fail. The old NXDOMAIN replaced the expected
positive answer without a new peer request. The corrected mock caches only
positive answers. Its failure and negative-response cases now reach the
configured peer on repeat.

## Encrypted forwarding transport

The optional `encrypted` profile exercises the transport part of
`S05-FORWARD-002`. A fresh, memory-only synthetic certificate is trusted only
by the trial client. Both the Hickory forwarder and the mock use the same
listener at `127.0.0.12:8853`, bind `127.0.0.22`, and request the same names
when switching from DoT to DoH over HTTP/2. The peer validates DNS framing for
DoT and the POST authority, path, content type and body for DoH. It checks RD,
QTYPE and the absence of public ECS inside the encrypted request.
[Trial](../../tools/resolver-spike/src/encrypted_trials.rs) · [Peer](../../tools/resolver-spike/src/encrypted_peer.rs)

| Check | Observed result |
| --- | --- |
| Transport and source attribution | Each of the four backend and transport combinations sent two cold queries on one authenticated connection. The warm lookup returned the cached answer and produced zero peer requests. The peer observed ALPN `dot` or `h2` as configured. Mutating the recorded source or transport while preserving the answer failed the observer. |
| SNI | Hickory DoT sent no SNI. Hickory DoH and both mock transports sent `peer.lab.example.com`. The initial probe expected SNI for every transport and failed on DoT. The corrected observer keeps the four positive cases distinct. [Pinned DoT connector](https://github.com/hickory-dns/hickory-dns/blob/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa/crates/net/src/tls.rs#L85-L108) |
| Certificate controls | All four combinations returned a typed unknown-issuer error for an untrusted certificate and a typed hostname mismatch for the wrong name with a trusted issuer. Each Hickory case made two TCP attempts with one retry configured. The peer recorded handshake EOF for both attempts. Each mock case made one attempt and sent the corresponding TLS alert. Both controls produced zero DNS queries. |
| Plain UDP fallback | The UDP observer received its positive control at the same endpoint. It received zero datagrams during all encrypted lookups and certificate failures and the 50 ms quiet windows. The provider admits only the configured destination and transport. |

The standalone profile enables Hickory's AWS-LC-backed HTTPS feature and
uses the existing Rustls, Tokio Rustls, HTTP/2 and rcgen versions for the
fixture and mock transport. The locked Rust 1.99.1 build, strict Clippy and
advisory audit passed. Both isolated runs reproduced the [encrypted report](resolver-spike-encrypted.json).
SNI-dependent DoT endpoints need an explicit adapter disposition. The Q031
forwarding source-bind rerun below uses separate network interfaces.

The later [native daemon correction](DOT-SNI.md) supplies that adapter
disposition and a named-host-only peer control. This standalone trial remains
the historical unmodified Hickory observation.

## Resolver source binding on isolated interfaces

The optional [veth trial](../../tools/resolver-spike/egress.sh) repeats
`S03-EGRESS-001` and `S03-EGRESS-002` at the S05 forwarding adapter's UDP
source selection boundary on separate client and peer
interfaces inside nested, disposable network namespaces. The peer binds
`192.0.2.200:53`; source A is `192.0.2.10` and source B is `192.0.2.11` on
the client interface. Each backend uses a retained A adapter, a B adapter,
and fresh B adapters after removal and restoration. Distinct question names
make cache hits unable to substitute for peer activity. The peer returns the
same `192.0.2.1` address for every successful lookup, so the
[independent peer trace](resolver-spike-egress.json) supplies source and
destination attribution.

Two fresh client/peer namespace pairs produced byte-identical reports. Both
Hickory and the mock sent A, B, then A on their retained adapters. After B
was removed, each fresh **and retained** B adapter returned a typed
address-unavailable error. The peer observed zero B queries through the
checked 50 ms window, while the retained A adapter still reached the peer.
Restoring B let both retained and fresh B adapters reach the peer from B.
The expanded [report](resolver-spike-egress.json) records 16 typed outcomes,
12 observed peer requests and five rejected controls: a wrong B source, a
removed observed request, an injected retained-B request while its source
address was absent, an invalid UDP source port, and a changed connection
attempt count. The earlier 12 outcomes
and 10 peer events are unchanged. Probe counters record each call to
Hickory's `BoundProvider.new_connection` and each mock UDP bind attempt.
Hickory's retained A adapter made **zero** new provider calls on both its
second and post-removal successful lookups. The peer saw different UDP source
ports in the sampled raw runs; these random ports are checked for validity
but excluded from the frozen report. The mock made one bind attempt per lookup.
With B removed, fresh and retained Hickory adapters made three and two
provider calls respectively, both returned `address_unavailable`, and neither
sent a peer packet. After restoration, retained B made one provider call and
succeeded from B; the fresh B adapter also succeeded. Every raw source port
was checked as a valid UDP port before normalization. Port inequality is not
an acceptance assertion because ephemeral allocation can repeat a port.
Two clean outer runs each matched the report across two isolated namespace
pairs. The initial expanded runs failed the old comparator and baseline before
the new phases were reviewed; their raw records remain ignored under
`.reference/resolver-spike/egress/`. An earlier probe exposed a classifier
error: Hickory wrapped address-unavailable `io::Error` in `NetError::Io`; the
classifier inspects that typed variant.
The first connection-counter run likewise failed the prior comparator.
An intermediate report compared random UDP port equality; it was replaced
with range validation before freezing this deterministic baseline. Its raw
ports remain in the ignored run directories.

This is an S05 Q031 adapter observation, not an original server comparison.
It covers UDP forwarding source binding and fresh and retained adapter
failure and recovery after an address disappears. Provider-call counts show
when Hickory reuses its logical connection path, but do not prove physical
UDP socket reuse. A settings change, original-server parity, encrypted
forwarding, iterative resolution and the production dispatcher require
separate evidence.
The [S05 backend decision](RESOLVER-BACKEND-DECISION.md) now selects project-owned orchestration. The Q031 integrated rerun and S05 acceptance remain pending.

## Encrypted caller cancellation

The optional `encrypted-cancel` profile holds the first reply at a controlled
DoT or DoH/2 peer until the 750 ms caller deadline expires. It then releases
the late reply and issues the same question through a fresh client. The peer
changes its answer from `192.0.2.1` to `192.0.2.2` only after the caller has
left. This compares Hickory and the mock on the same bound source and listener.
[Probe](../../tools/resolver-spike/src/encrypted_trials.rs) ·
[Typed observations](resolver-spike-encrypted-cancel.json)

All four backend and transport combinations observed one held request, zero
new requests in the 50 ms window after expiry, one rejected late reply, and
one fresh request on a second connection. The fresh client received
`192.0.2.2`. The encrypted peer recorded `127.0.0.22` as the source and
`127.0.0.12:8853` as the listener for both requests. Two independent network
namespaces reproduced the report byte for byte on Rust 1.99.1.

The first fixture run failed when DoT's canceled TLS connection closed without
`close_notify`; the peer now treats that close as an expected cancellation
only in the gated trial. The first DoH/2 run failed when the delayed response
was rejected by the reset stream with h2's `unexpected frame type` user error;
the peer counts that exact late-reply result. Other peer errors still fail the
trial. These failed observations and corrections are fixture behaviour, not
evidence of an original server outcome.

The `encrypted-reuse` profile keeps the same client after its caller expires,
releases the held `192.0.2.1` reply, and asks the same question after the peer
has switched to `192.0.2.2`. The [uncorrected observation](resolver-spike-encrypted-reuse-before.json)
reproduced twice in independent processes: the mock DoT client reused its byte
stream, read the old reply, and rejected its transaction ID. Hickory DoT and
both DoH/2 clients received the new answer. The
[corrected observation](resolver-spike-encrypted-reuse.json) also reproduced
twice in independent network namespaces. The mock now drops a DoT connection
when its exchange is canceled and reconnects for the next lookup. Both DoH/2
clients retain their connection; the canceled and followup requests use
separate streams. All four followups received `192.0.2.2` from one new peer
request. The observer saw no extra requests during the 50 ms expiry window.
These are adapter and synthetic peer observations; they do not establish the
original server's cancellation or connection policy.

Multiple waiters, disconnect timing, and the original server's same-client
late-response behavior remain open under Q026. The [backend selection](RESOLVER-BACKEND-DECISION.md)
does not close these integration checks. The separate [Q022 per-feed check timestamps](../s04/CHECK-TIME.md)
also require new reference observations; HTTP activity windows alone do not
close that claim.

### S05-SHARING-002 connection identity regression

[Resolver trial 52617417481](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52617417481/job/162823016747)
failed the mock DoT recovery assertion at `141131be`. The hosted failure
did not record the two source ports. A local reproduction restricted
`net.ipv4.ip_local_port_range` to 48480 through 48484 inside each fresh
loopback-only network namespace. The original executable failed 18 of 18
runs. Two diagnostic runs observed two accepts from an identical socket
address, the correct fresh answer `192.0.2.2` and one new request. The
observer had classified both accepts as the same connection.

At `0eb151f6` the [peer](../../tools/resolver-spike/src/encrypted_peer.rs)
assigns each accept an ordinal within its trace. The regression
`reconnect_from_the_same_address_is_a_distinct_connection` checks distinct
identities and preserves the socket address in reference JSON. All 18
restricted-port runs matched the [unchanged report](resolver-spike-encrypted-reuse.json)
byte for byte. The 750 ms deadline and both 50 ms windows were unchanged.
With the normal port range all six resolver CI scenarios matched twice.
The default, encrypted and validation profiles passed 3, 5 and 15 tests
respectively on locked offline Rust 1.99.1. Validation Clippy passed.
This corrects the probe only. Q026 remains open.

## Signed forwarding and validation status

The `validation` profile repeats the `S05-FORWARD-002` transport fixture over
DoT and DoH/2. It creates ephemeral Ed25519 keys for `example.com.` and
`lab.example.com.`, trusts only the parent key, and establishes the child
delegation with a signed SHA-256 DS record. Each scenario keeps the leaf A
answer and route fixed. Only the signature, delegation, or validation setting
changes. The raw mock independently reads the peer's answer before any
resolver validation. [Probe](../../tools/resolver-spike/src/validation_trials.rs)

| Response from the peer | Validation enabled | Repeat with the same resolver |
| --- | --- | --- |
| Valid signature and matching DS | `Secure` proof after the leaf A, child DNSKEY, child DS and parent DNSKEY queries | `Secure` proof and zero peer requests |
| One bit changed in the leaf RRSIG | Typed `DnssecBogus` error | One new A query and the same error |
| Valid leaf signature and parent-signed DS for an unrelated key | Typed `DnssecBogus` error | One new A query and the same error |
| Unsigned child with a signed NSEC denial of DS | `Insecure` proof after observing the delegation | `Insecure` proof and zero peer requests |

Each validation-disabled resolver sent one A query with DO clear and returned
`Indeterminate` proof regardless of the scenario. It stayed alive while the
validating resolver fetched and verified its own records. A final bypass
lookup returned its original proof and answer with zero peer requests, even
after a validation failure for the same name and route. The two resolver
instances model separate caches for the two validation settings.

The peer set AD clear. Hickory exposed `Secure` proof and still returned a
clear AD flag at the adapter. The raw mock observed EDE code 0 and the offered
RRSIG on the EDNS query for the signed cases. Its query without EDNS returned
the A record with neither EDE nor RRSIG. Hickory retained the peer's EDE on
cold successful lookups and omitted it on warm ones. The typed validation
errors exposed no message, RCODE, AD or EDE. These are adapter observations.
The pinned server's client reply capture separately observes AD, SERVFAIL,
EDE and CD from supplied worker results, including an open AD compatibility
difference. A live UDP trial now also exercises the original validator and
client reply path. It observes different EDE codes for a bad signature and a
missing matching DNSKEY, with both failures served from cache on a repeat.
Encrypted end-to-end equivalence and the resolver's mapping of these results
remain open. [Client reply capture](RESOLVER-REPLY.md) · [Live validation](RESOLVER-VALIDATION.md) · [Typed observations](resolver-spike-validation.json)

A separate [UDP forwarding comparison](RESOLVER-VALIDATION.md#matched-udp-forwarding-adapter-trial)
uses the original peer endpoint and five signed scenarios. It measures the
candidate's CD, cache, EDE and bypass gaps against the original observations
without treating adapter outcomes as client replies.

Both isolated runs reproduced the validation report on Rust 1.99.1. The
standalone profile adds Hickory's AWS-LC-backed DNSSEC feature and uses the
already locked `time` crate to set signature validity relative to each test
run. Keys remain in process memory.

## Iterative DNSSEC validation

The `--iterative-validation` trial constructs Hickory Recursor with
`ValidateWithStaticKey` and an in-memory synthetic root trust anchor. Its peer
serves signed root, `com.`, `example.com.` and `lab.example.com.` data at
`127.0.0.12:53`; the adapter binds `127.0.0.22`. The mock and DNSSEC-unaware
Recursor use the same peer and four scenarios. Existing reference captures
still use port 8854 and do not enter the trial's referral branch.
[Probe](../../tools/resolver-spike/src/validation_trials/iterative.rs) ·
[Typed observations](resolver-spike-iterative-validation.json)

| Trial | Cold result | Warm peer requests |
| --- | --- | ---: |
| Mock, all scenarios | One A request, `Indeterminate` answer | 0 |
| Hickory unaware, all scenarios | Four iterative requests, `Indeterminate` answer | 0 |
| Hickory validating, valid chain | Eleven requests from root referral through DNSKEY and DS; `Secure` A and RRSIG | 0 |
| Hickory validating, altered leaf signature or wrong delegation key | Eleven requests; adapter rejects Hickory's `Bogus` proof | 0 |
| Hickory validating, signed denial of child DS | Eleven requests; `Insecure` unsigned A | 0 |

The raw validating Recursor returned an A record tagged `Proof::Bogus` for each
corrupted case. The first adapter trial exposed that its plain-answer fallback
would have served this record. The corrected adapter rejects `Bogus` and
`Indeterminate` answer proofs from a validating Recursor before returning a
message or typed answer. It also restores the original question to validating
responses that Hickory returns without a question section; other question
mismatches still fail. Cold, warm and typed lookups now reject both corrupted
cases, including their cached replies. A focused Rust test covers the four
proof states, including the unobserved `Indeterminate` validating branch.
Source and DO-flag mutation controls fail even when the answer bytes are
unchanged. Two independent isolated
processes reproduced all twelve trials byte for byte on Rust 1.99.1. The
existing `validation` and `signed-stale` profiles still match their frozen
reports. [Adapter](../../tools/resolver-spike/src/adapter.rs) ·
[Pinned constructor](https://github.com/hickory-dns/hickory-dns/blob/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa/crates/resolver/src/recursor/mod.rs)

### Four-authority replay

On 16 December 2026 the [paired replay](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49760192033)
exercised `S05-VALIDATION` with the same four scenarios and both Hickory
policies. Each of the eight additional trials used fresh keys and a fresh
recursor. Each authority bound its own loopback UDP socket on port 53.
The mock still measures a direct lookup against the single peer.

| Authority | Listener | Questions in a validated cold lookup |
| --- | --- | --- |
| Root | `127.0.0.12` | NS and DS for `com.`, root DNSKEY |
| `com.` | `127.0.0.13` | NS and DS for `example.com.`, own DNSKEY |
| `example.com.` | `127.0.0.14` | NS and DS for `lab.example.com.`, own DNSKEY |
| `lab.example.com.` | `127.0.0.15` | A, then own DNSKEY or own NS for the unsigned child |

The [first probe](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49758831581)
expected a resolver error for the altered signature. The raw recursor
returned the address with a `Bogus` proof. The adapter rejects that result.
The [next probe](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49759453960)
stopped at the unsigned child's NS query because the fixture only handled
parent referrals. The child now answers its own apex NS query authoritatively.

The probe checks each destination against the receiving socket before
comparing the two topologies. A substituted listener must fail even when
the query and response are unchanged. Both runs matched the original
single-peer report, including zero additional requests over the 50 ms
observation window after each warm and typed read. The separate forwarding
and signed-stale trials also reproduced their reports twice. The
[offline verifier](../../tools/reference/reviewed_evidence.py) checks the
saved query order, flags, typed results and digest. The destination check
requires the running probe. No captured answer or baseline was replaced.

This is adapter evidence. It does not establish parity with the original
iterative resolver's client reply, EDE or cache policy, and it does not select
a production backend. The synthetic signer and validating candidate both use
Hickory primitives; independent reference and standards evidence is still
needed for DNSSEC conformance.

Q025–Q027 remain open after the [backend selection](RESOLVER-BACKEND-DECISION.md). The remaining trials include
original-equivalent iterative DNSSEC client replies and integrated Q031
connection reuse.
The unsigned stale wait trials cover early and late replacement for A and negative
answers. The signed stale replay matches the original's client replies for
one late valid and two bogus refresh timings. Its retry and CD differences
and the signature-expiry policy await review. [Signed stale comparison](RESOLVER-SIGNED-STALE.md)

```sh
cargo +1.99.1 fetch --locked --manifest-path tools/resolver-spike/Cargo.toml
cargo-audit audit --file tools/resolver-spike/Cargo.lock --deny warnings
cargo +1.99.1 clippy --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --all-targets -- -D warnings
bash tools/resolver-spike/run.sh
cargo +1.99.1 clippy --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features encrypted --target-dir tools/resolver-spike/target/encrypted --all-targets -- -D warnings
bash tools/resolver-spike/run.sh --encrypted
bash tools/resolver-spike/run.sh --encrypted-cancel
bash tools/resolver-spike/run.sh --encrypted-reuse
bash tools/resolver-spike/egress.sh
cargo +1.99.1 clippy --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation --target-dir tools/resolver-spike/target/validation --all-targets -- -D warnings
bash tools/resolver-spike/run.sh --validation
bash tools/resolver-spike/run.sh --iterative-validation
```
