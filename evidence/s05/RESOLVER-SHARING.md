# Original resolver shared work after one caller times out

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
client-wire comparison, TCP and encrypted disconnects, distinct deadlines
across transports, and capacity admission remain unverified. Q026 and the
S05 resolver decision remain open.

```sh
bash tools/reference/capture_resolver_reply.sh --sharing
python3 tools/reference/verify_evidence.py
```
