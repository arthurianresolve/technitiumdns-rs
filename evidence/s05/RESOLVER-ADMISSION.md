# Original resolver admission at one-worker capacity

`S05-ADMISSION-001` (Q025) now has a paired live reference for the pinned
server's resolver task pool. The runner chose one CPU from its existing
affinity mask for the isolated process. It verified that the .NET runtime
reported one processor and configured `MaxConcurrentResolutionsPerCore = 1`.
The server then reported one worker and a 50-entry queue. This changed only
the disposable capture process, not the host affinity or toolchain defaults.
[Inputs](resolver-admission-inputs.json) · [Paired reference](resolver-admission-reference.json)

A synthetic UDP forwarder first answered `warm.lab.example.com` with
`192.0.2.3`, TTL 60. It then held the reply for `held0.lab.example.com` while
50 distinct names entered the resolver queue. Reflection over the original
task pool's bounded channel reader measured 50 queued items alongside 51
entries in the original task registry. The peer received one question for the
active worker and no additional question during the 50 ms quiet window at
capacity.

| Request at capacity | Original observation |
| --- | --- |
| Warm cached name | `192.0.2.3`, TTL 60, in 1–2 ms; zero new peer questions. |
| Same name as the held worker | SERVFAIL with EDE 0, “Waiting for resolver. Please try again,” after its own 1,000 ms client timeout; the task count stayed 51. |
| Next distinct name beyond the 50 queued keys | No client reply through a 1,300 ms observation window; the task count stayed 51 and queue occupancy stayed 50. |
| After the held peer reply and 50 queued peer replies | Task count and queue occupancy returned to zero. Retrying the dropped name reached the peer and returned `192.0.2.1`, TTL 60. |

Two paired captures in four independent server processes (`1037528`,
`1037555`, `1037663`, `1037716`) produced identical normalized records.
The replacement report adds three directly measured channel occupancies;
every field shared with the prior paired report matched exactly. Queue fill
took 9 ms; the overflow socket observed no response for 1,302–1,304 ms.
The later retry on that socket was a positive observer control. The comparator
decoded the client and peer packets,
checked all 50 distinct queued peer names and their flags, and rejected six
controls: a missing queue observation, false overflow drop, changed warm
answer, hidden occupied task, hidden queued item and reused process. Raw
packets, ports and precise timings remain under `.reference/`. Loaded assembly
digests are checked before capture and bound in the offline report.

The pinned server [constructs the pool](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L6241-L6249)
with 50 queued tasks per worker, and its [full-queue branch](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5000-L5023)
drops the request. The standalone Rust worker trial currently refuses a
distinct miss as soon as its one-worker limit is occupied. Its cache-first
wrapper can serve a warm hit at that limit. The queue and drop difference
needs a reviewed disposition before production resolver selection.

This case uses one policy view and UDP clients. Local answers, different
views, TCP and encrypted clients, queue and waiter peaks in a production Rust
resolver, and a client-wire comparison remain unverified. Q025 and S05 stay
open.

```sh
bash tools/reference/capture_resolver_reply.sh --admission
python3 tools/reference/verify_evidence.py
```
