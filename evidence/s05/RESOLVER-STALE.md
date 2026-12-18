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

## Rust candidate comparison

Both the Hickory forwarder and the mock ran all eight trials against
`age.lab.example.com` with the original wait, TTLs, SOA values and response
order. The worker cache controlled publication with the adapter response
cache disabled. The probes compared the first and next reply's RCODE, A
address or SOA, TTL, and EDE code and text against the original capture.
Omitting EDNS preserved the stale records and removed EDE in the Rust wire
check. Early success used the fresh result. After a stale reply, the worker
stayed active with zero caller waiters and published the replacement on
completion. Without an eligible stale record, the client kept waiting. After
early failure the candidate used a separate retry deadline to serve the old
answer with TTL 10 and EDE 3. It kept the original RRset expiry and stale
limit separate from that deadline.

Hickory exposed the unsigned negative replies as typed no-records results
with the SOA and negative TTL. The mock exposed the original wire reply.
Both entered the same cache as negative data. A late A result replaced stale
NXDOMAIN and NODATA. An early NXDOMAIN replaced the stale A with SOA serial 2
and no stale EDE. Unit checks cover negative TTL clamping, referrals, and
uncacheable negatives without an SOA. A replacement in one view left the
other view's entry intact.

The first candidate run found an outstanding Hickory retransmission in the
observer queue. The corrected probe observed attempts while the reply was
held and while the worker completed, before opening the warm-read window.
Hickory used two refresh attempts when the stale A, NXDOMAIN or NODATA reply
preceded release. It used three attempts for early SERVFAIL and for held
success without eligible stale data. Early positive and negative replacement
used one attempt each. The mock and the original each used one refresh
attempt per trial. Both candidates observed zero requests on the final read.
Two isolated Rust runs agreed on all 16 adapter trials. [Candidate observations](resolver-spike-stale.json)

The signed stale and failed-refresh controls have a separate paired reference
and Rust replay. The unsigned comparisons cover A questions and their
negative responses under the exact question and view key. [Signed stale comparison](RESOLVER-SIGNED-STALE.md)

An [NS-only referral refresh](RESOLVER-STALE-REFERRAL.md) was subsequently
captured in four pinned-original processes. It replaced an old stale A with
empty NOERROR, which the next client received without another peer query.
Rust intentionally retains the stale A; independent adjudication and a
matched candidate replay remain open.

```sh
bash tools/reference/capture_resolver_reply.sh --stale
bash tools/resolver-spike/run.sh --stale
python3 tools/reference/verify_evidence.py
```

## Offline review

Codex reviewed Q027 revision 2 on 16 December 2026. At
[8381b57](https://github.com/arthurianresolve/technitiumdns-rs/commit/8381b573282c656b827461874dee64addc9d7bb2)
the offline verifier accepted a changed published generation, zero expiry
and an empty peer trace in separate copies of the late positive trial.
The next wire reply still matched. A substituted old address on the wire
already failed.

The [comparator](../../tools/reference/compare_resolver_stale.py) now checks
the two worker results, cache content, generation, expiry, stale limit,
retry deadline and ordered peer observations for all 16 unsigned trials.
It derives the clock from the input schedule and the cache data from the
original capture. The recorded attempt counts apply only to this probe
profile. The original and mock used one refresh attempt each. Hickory's
additional attempts remain visible. The trace records identical requests
in order and cannot identify individual retransmissions by transaction ID.

Run `python3 tools/reference/verify_evidence.py` for the
[mutation checks](../../tools/reference/test_compare_resolver_stale.py).
The [S04 addendum](../s04/REVIEW-02.md#replay) identifies the shared test run.
No new resolver capture was made in this offline review. Q027 stays open
for the [signed trial decisions](RESOLVER-SIGNED-STALE.md) and integrated
resolver replay. The S05 owner must reassess the counts on changes to
adapter versions, retry policy, timing, routes or observation windows.

## Production candidate increment

The [opt-in native resolver path](RESOLVER-PRODUCTION-STALE.md) now exercises
the eight unsigned scenario shapes with controlled loopback peers and a real
daemon process. Its shorter library wait and production feature boundary do
not establish matched reference parity. The signed and review gates above
remain open.
