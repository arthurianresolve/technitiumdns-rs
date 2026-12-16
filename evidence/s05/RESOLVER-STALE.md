# Original resolver stale refresh behavior

For `S05-STALE-001` and `S05-STALE-002` (Q027), clients queried the pinned
Technitium server for `age.lab.example.com` over UDP in a private loopback-only
namespace. A controlled forwarder primed the original cache with a one-second
TTL, then held the next reply at its receiving socket. The harness observed
the entry's transition from fresh to stale through the public cache query API.
It released the peer before the wait elapsed, after the client received stale
data, or after the wait elapsed without a client reply. It read the resulting
cache and repeated the client query. [Inputs](resolver-stale-inputs.json) · [Paired reference](resolver-stale-reference.json)

The client's short wait was 600 ms, the full client timeout was 2,500 ms,
and the forwarder timeout was 4,000 ms. The stale window was 20 seconds except
in the one-second stale-limit trial. The advertised stale TTL was 30 seconds.
The failed-refresh reset interval was 10 seconds. Prefetch and global DNSSEC
validation were disabled.

| Trial | First reply after expiry or cache miss | Next read and observed cache state |
| --- | --- | --- |
| Held positive refresh | Old A, TTL 30, EDE 3. Received before the peer was released. | New A, TTL 20, no EDE. Fresh generation. |
| Early positive refresh | New A, TTL 20, no EDE. | Same fresh generation. |
| Early SERVFAIL | Old A, TTL 10, EDE 3. | Same A and EDE. Original TTL stayed at one second and `WasExpiryReset` was set. |
| Missing cache entry | No response during the short wait. Client received the new A after release. | New A, TTL 20, no EDE. |
| Entry beyond its stale limit | Cache observer first found an eligible stale entry, then found it absent. Client waited for the new A. | New A, TTL 20, no EDE. |
| Held refresh of NXDOMAIN | NXDOMAIN with the old SOA serial, TTL 30, EDE 19. | New A, TTL 20, no EDE. |
| Held refresh of NODATA | NOERROR with the old SOA serial and no answer, TTL 30, EDE 3. | New A, TTL 20, no EDE. |
| Early NXDOMAIN replaces an old A | NXDOMAIN with the replacement SOA serial, TTL 20, no EDE. | Same fresh negative answer. |

The cache reported `Disabled` proof for every observed record. Client and
upstream queries had EDNS with DO and CD clear, and every client response
had AD clear. The peer received one prime request where applicable and one
refresh request in every trial. The next read completed with zero upstream
requests through its subsequent 50 ms observation window.

Independent decoding checked the client and peer question, transaction IDs,
header flags, OPT, A address, SOA serial and EDE. The comparator rejected a
next read that lost the observed successful refresh, a missing peer request,
reversed stale/release order and reuse of a process. Processes 843135 and
843285 agreed on eight trials. Processes 845318 and 845934 reproduced the
normalized report byte for byte. The previous recursive reply capture of 54
cases also reproduced after the runner gained this mode. Raw packets and
actual scheduler timings stay under the ignored capture directory.

The reference covers unsigned UDP forwarding. S05 still needs stale handling
under validation, including a signed stale answer and a failed signed refresh,
and candidate support for negative cache replacement. The observations above
do not close Q027.

```sh
bash tools/reference/capture_resolver_reply.sh --stale
python3 tools/reference/verify_evidence.py
```
