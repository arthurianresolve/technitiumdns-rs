# Original resolver work after caller timeout and disconnect

> Historical observations. The [S05 exit review](EXIT.md) records the subsequent daemon results and remaining limits.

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
typed error and its Hickory backend may retry the held UDP query. A production
client-wire comparison, server-side disconnect detection, encrypted disconnects,
distinct deadlines across transports, and capacity admission remain unverified.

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
ticket leaves. An integrated Rust TCP disconnect and client-wire trial is
needed before treating those different boundaries as a compatibility verdict.
The [new dispatcher replay](#dispatched-client-replay) compares both recorded wire cases. The [component decision](RESOLVER-CLIENTS.md) records the current integration boundary.

```sh
bash tools/reference/capture_resolver_reply.sh --sharing
bash tools/reference/capture_resolver_reply.sh --disconnect
python3 tools/reference/verify_evidence.py
```

## Dispatched client replay

The [Rust replay](../../tools/resolver-spike/src/validation_trials/sharing.rs) uses the workspace TCP and UDP listeners on the same address, the production dispatcher, a single forwarding worker with two waiter slots and a separate two-entry cache. The test clock does not advance between publication and the immediate warm read. The ingress deadline leaves time to encode the resolver's timeout reply. Each caller has its own one-second resolver budget. A retained fill still occupies its worker slot and remains subject to the four-second worker deadline. Direct lookup cancellation and the default worker behaviour stay unchanged.

Setting the high-level attempt count to one [still yielded three datagrams](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49789850849) during each held exchange. The [pinned UDP stream](https://github.com/hickory-dns/hickory-dns/blob/12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa/crates/net/src/udp/udp_client_stream.rs#L77-L96) has its own retransmission interval. The test route now sets that interval to its worker budget. No other route receives this override.

The [corrected run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49790219293) compares the replies to the original records with an [independent decoder](../../tools/reference/compare_sharing_clients.py). In both cases the peer received one question before release and zero additional requests through the final quiet window. The UDP case reached two waiters. After the first caller received SERVFAIL and EDE 0, the other client still held its slot. It received the released answer before its deadline. The TCP case reached one waiter. After the client closed and the resolver deadline elapsed, the worker was still present with zero waiters. Both workers completed, released their slots and populated the cache. The next UDP lookup returned the replacement address with TTL 60.

This tests a client-side close. It does not timestamp the server's receipt of FIN. Q026 still needs the combined stale and staggered-deadline variants and independent cancellation and recovery checks on the integrated path. The earlier cancellation-only experiment remains useful for callers that do not opt into cache filling.

```sh
bash tools/resolver-spike/run.sh --sharing-clients
```
