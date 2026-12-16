# Original resolver work after caller timeout and disconnect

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
Q026 and the S05 resolver decision remain open.

```sh
bash tools/reference/capture_resolver_reply.sh --sharing
bash tools/reference/capture_resolver_reply.sh --disconnect
python3 tools/reference/verify_evidence.py
```
