# Q046 original-server resource telemetry

Two fresh processes ran the development-only [observer](../../../tools/reference/OriginalResourceReporting/Program.cs)
for `S01-RESOURCE-001` at `c4cf0fc22e69a5b6c1b0d476974a0cd62fe238d0`.
Each ran on one CPU in its own network namespace with synthetic clients and
peers. The observer checked the loaded assemblies against the pinned builds
of [DnsServer](https://github.com/TechnitiumSoftware/DnsServer/tree/9c16176002f17d88a255180d2668169411dc39e7)
and [TechnitiumLibrary](https://github.com/TechnitiumSoftware/TechnitiumLibrary/tree/e977ca5c56e0eda080b17fcd6eb4291c108be7db).
The SDK was 10.0.405 and the runtime was 10.0.16.

[Observations](observations.json) retain each trial's 28 checkpoints, configured
limits, DNS replies, queue pressure and process samples. The [comparison](comparison.json)
binds the observations to the capture, fixture and runner digests. Both runs
passed nine groups of assertions and the checker rejected 14 negative controls.
Raw logs, keys, certificates and binaries stay outside Git.

## Observed behavior

The resolver admitted one held worker and 50 queued tasks. It refused the
next task, then completed all 50 and drained the queue. This exercises the
resolver task pool. Loopback clients bypass QPM enforcement.

All three servers retained one flight as established TCP connections fell
from two to one to zero. A third request over UDP joined before peer release.
It got the expected A record and the flight drained. Only that completed
request incremented the lifetime counter during each disconnect sequence.
The two configured peers used a 1,200 ms client timeout. The iterative server
used 10,000 ms. All held schedules waited 1,750 ms after the second close.

| Upstream | Root NS | A requests before release | Extra A after release | Warm peer requests |
|---|---:|---:|---:|---:|
| Built-in iterative UDP | 1 | 2 | 0 | No warm probe |
| Configured UDP | 0 | 1 | 0 | 0 |
| Configured DoT | 0 | 1 | 0 | 0 |

The configured routes returned TTL 60 on rejoin and 59 after the 500 ms
quiet window and release sample. A second unique DoT name then completed
over the same TLS stream. The observer saw one accept and two queries,
one busy transaction during the hold and one idle connection after each
answer. After imposing a 16-minute last-query age, it invoked the original
maintenance callback and observed removal. All three shutdown samples had
zero flights and empty queues.

In a separate iterative schedule the first TCP caller received SERVFAIL
with EDE 0 at the 1,200 ms deadline. A UDP survivor joined at 600 ms.
The survivor and the later rejoin received correlated answers from one peer
exchange. The lifetime counter increased by three.

## Why the native repeat observation changed

The [earlier observations at 165b5f26](https://github.com/arthurianresolve/technitiumdns-rs/blob/165b5f261853f1490e87c48e2f4df0ac9e390037/evidence/material-improvements/original-resource-reporting/observations.json)
name producer `47368df6`. The old observer read queued datagrams only after
sending the first answer. Its count of one extra A request in that window
could not establish when the retry arrived. The 1,750 ms hold exceeds the
original 1,500 ms iterative timeout. Both new runs drained and validated
the second A **before** answering either A request. Neither received another
request during the subsequent quiet window. The three total requests include
the root NS lookup.

Both comparisons retained all 17 prior checkpoints. The common resolver,
cache and TLS samples matched. Across the three previous lifecycle records,
only the attribution of that retry changed. The new DoT warm lookup accounts
for one additional cached response in the four later DoT statistics samples.
The configured UDP case is new. The historical `S01-RESOURCE-NATIVE-REPEAT`
entry preserves the correction for independent review. There is no established
intentional post-release difference or matched iterative traffic claim.

## Limits of the measurements

The original exposes no worker-acquisition waiter counter, separate cache byte
charges, failure or expiry counts, request-slot registry or upstream socket total.
Flight and RSS ceilings are unconfigured. Sampled process descriptors include
clients and listeners. RSS and descriptor deltas have explicit comparison bounds.

An initial pair at `2c61ec7a` disagreed only on periodically sampled subnet
counts at six late phases. The [server timer](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L6053-L6073)
runs independently of the caller sequence. The checker retains absence as null
and distinguishes an empty sample from one shared /24 plus one or two /32
entries. Both counts and presence remain in each trial. The comparator
rejects impossible counts and still compares request-slot availability,
resolver state, cache, lifetime statistics and TLS ownership exactly.

## Reproduction and review

Run `tools/reference/capture_original_resource_reporting.sh` from the clean
producer revision with the pinned local builds. Then follow the
[paired replay instructions](../q046-ownership-follow-up.md#reproduction).
The [candidate comparison](../candidate-resource-comparison.json) uses the
configured UDP and DoT routes as counterparts. Independent review, structural
coverage and S01 acceptance remain open.
