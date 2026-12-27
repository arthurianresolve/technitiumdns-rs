# Foreground resolution during prefetch and stale refresh

**Reserving one worker let a client miss reach the upstream peer while
both background operations were still held.** With only one worker,
reserving it for clients also prevented eligible background replacements.
The next read could still see the old record. Choose a reservation smaller
than the worker count when background updates must make progress.

The [24-process capture](report.json.gz) at `87ce2fb2` covers Q025, Q026
and Q027 under `S05-ADMISSION-001/002`, `S05-SHARING-001/002` and
`S05-OBSERVABILITY-001`. Each [profile](../../../tools/reference/background_cases.py)
ran twice in opposite orders, with fresh caches, a loopback UDP peer and
a co-hosted local zone. Across four Technitium and 20 Rust processes the
[verifier](../../../tools/reference/verify_background.py) checked 632 client
requests, 248 replies including 24 local controls, 384 expected silent drops,
112 peer exchanges and 136 task or pool snapshots.

## One worker and a 50-entry queue

The [reference host](../../../tools/reference/ResolverBackground.cs) used
one CPU and one resolution per core. The pinned
[task pool](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L6234-L6249)
sets a queue of 50 per worker. [Prefetch and ordinary work](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L4964-L5024)
share the task map and pool. The original exposes no equivalent reservation
or per-class worker caps. The Rust controls vary those settings against
the common one-worker schedule. Rust's default queue size is zero. This
comparison explicitly configured 50.

The peer primed A at `192.0.2.1` for 20 seconds to trigger prefetch or
one second to trigger stale refresh. After expiry the stale response
advertised TTL 7 with EDE 3. A replacement used `192.0.2.2` at TTL 60.

| Policy | Unrelated client miss | Next read of the primed name |
| --- | --- | --- |
| Technitium and Rust with reservation and class caps omitted | Two tracked lookups, one queued. The miss sent no peer query in a 100 ms hold and proceeded after background release. | Fresh replacement in both schedules. |
| Rust with one reserved worker | The miss reached the peer with no queue. Both background attempts hit the aggregate limit. | Old fresh A during prefetch or old stale A during refresh. |
| Rust with the selected class cap at zero | The miss reached the peer with no queue. The selected class rejected both attempts. | Same old generation as with the reservation. |

All 24 client replies across the four Rust runs with omitted controls
matched the corresponding original replies. Of 48 configured replies,
only the eight final reads differed after correlating each client's ID.
Every local control returned `192.0.2.77` during the hold. Rust sent
upstream DO=1 and Technitium DO=0. The comparison tests ordering and
cache state. CPU affinity and the observation mechanisms differ, so it
does not establish a latency or throughput ranking.

## Mixed UDP and TCP pressure

Eight Rust daemons each used three workers, one reserved worker, one
foreground queue position and four waiter permits. Four runs left both
class caps unset. Four set each cap to one. Each policy ran with the
default 16 per-peer ingress slots in groups of eight requests and with
64 slots in bursts of 32 distinct names then 16 same-name requests.

1. Hold one prefetch and one stale refresh. The next eligible requests
   get their old fresh and stale answers without another peer query.
   They increment either the aggregate limit twice or each class limit once.
2. Hold a UDP client miss on the remaining worker. A TCP caller joins it.
   A second name fills the foreground queue. The next 32 names receive
   no reply and increment the queue rejection count exactly 32 times.
3. At full flight capacity a stale caller joins the existing refresh,
   returns the old A after the 150 ms wait and releases its waiter permit.
   Another UDP caller joins the client miss. The next 16 would-be joiners
   hit the waiter limit. The local zone still answers.
4. Release only the client miss. All three callers receive correlated
   replies. The queued name and a retry of the first rejected name both
   complete before either background release. The dropped sockets stay
   silent through drain. The two background replacements and the two
   foreground answers then serve warm reads with no new peer work.

Each run recorded 66 resolver requests, six fresh hits, 60 misses including
48 rejections, three stale replies, three joins, seven foreground starts
and two background starts. All nine starts reached the peer once. The
final snapshot showed seven entries, no failures or validation reuse and
no remaining flight, worker, queue or waiter use. The daemon samples under
a nonblocking lock. The collector retries unavailable observations and
requires a complete snapshot before moving on.

## Reproduction and limits

Run offline at the repository root with Git history available.

```sh
python3 -B tools/reference/verify_background.py
PYTHONPATH=tools/reference python3 -B -m unittest test_background test_s05_followups test_archive_qualification
```

For a live repeat use the producer revision, the [stock daemon](../cache-default-48af38e9/README.md)
and the [same private reference layout](../stale-ttl-d465cf5e/README.md#reproduction-and-exclusions).
The collector checks the original repository revisions, uses .NET SDK
10.0.405 and verifies the loaded assembly identities before starting the
server. The new driver built with zero warnings and errors and ran on
.NET 10.0.16. Keep configuration, build logs and raw captures private.

```sh
export TDNS_STALE_PARENT_NETNS="$(readlink /proc/self/ns/net)"
unshare -Urn python3 -B tools/reference/capture_background.py \
  --private "$PRIVATE" --stock "$STOCK" --output "$OUT/background"
```

The excluded first mixed pilot offered 32 simultaneous requests under the
16-slot ingress setting. Only 25 reached the resolver rejection counter.
It could not establish the reason for the other seven. The complete
repeats used the two explicit burst schedules above and reconciled every
request. The first publication mutation test selected both releases of
the same name. It now targets the replacement generation.

These controlled bursts exercise admission with resource reporting enabled.
Sustained representative load, reporting overhead, encrypted-client limits,
structural coverage and independent review remain separate. The
[decision](../COMPATIBILITY-ADJUDICATION.md#decisions-for-independent-review)
remains pending.
