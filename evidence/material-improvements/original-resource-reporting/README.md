# Q046 original-server resource telemetry

This evidence records two fresh runs of the pinned Technitium DNS Server for
`S01-RESOURCE-001`. Both ran the development-only .NET observer built from
source commit `39a9dd358c02bc9d1a66a7f7152582d98ceb634f`, with one CPU in
separate isolated network namespaces. The DnsServer source was
`9c16176002f17d88a255180d2668169411dc39e7`, TechnitiumLibrary was
`e977ca5c56e0eda080b17fcd6eb4291c108be7db`, and the SDK was `10.0.405`.
Only synthetic loopback clients and peers were used.

[`observations.json`](observations.json) contains the measured queue,
lifecycle, connection, cache, statistics and process samples for each run.
[`comparison.json`](comparison.json) binds the observations to the fixture,
runner and source digests, records process-sample bounds and seven rejected
negative controls. Raw captures, generated certificates and built
assemblies remain under the ignored `.reference/` directory.

## Observed behavior

- The original resolver pool used one worker and a queue allowance of 50.
  With the worker held, all 50 queue slots were accepted, the next task was
  rejected, and all 50 queued tasks completed after release. Queue occupancy
  moved from 50 back to zero. This did not exercise the separate client QPM
  limiter.
- In each native and explicit DoT lifecycle, two TCP callers were connected
  while one flight was held. After disconnecting the first and then the second,
  one flight remained. A third UDP caller received the answer after peer
  release, and the flight count returned to zero.
- The native scenario observed one additional peer A query after release in
  both runs. The observer answered it and waited for the resolver state to
  drain. The explicit DoT scenario observed no additional query. These are
  pinned-original observations; this capture does not decide whether the Rust
  candidate should match them.
- In the separate 1,200 ms deadline schedule, the first TCP caller received
  SERVFAIL with EDE 0. A UDP survivor joined after 600 ms, the later UDP rejoin
  shared the same flight, and both received answers after one peer exchange.
  No post-release peer query was observed.
- The original lifetime query counter increased by one for the successful
  surviving response. Three request messages were sent in each lifecycle; the
  two disconnected requests did not increase that counter.
- Explicit DoT held one busy connection and transaction. After the answer it
  retained one idle connection. Sampling plus a second unique request reused
  the same connection (one accept, two queries). After imposing a 16-minute
  last-query age, maintenance removed the expired pool entry.
- After shutdown, both resolver samples showed zero flights and zero queued
  tasks. RSS and descriptor counts were sampled; their deltas between the two
  fresh runs stayed within the declared bounds.

## Unavailable measurements

The original server does not expose worker-acquisition waiter counts, a
separate flight ceiling, cache byte charges, failure-entry totals, expiry-index
record counts, client request-slot ownership or upstream socket ownership.
Those fields remain explicitly unavailable. The resolver flight limit and RSS
budget are unconfigured; sampled RSS is not a configured memory limit. Process
socket descriptors include listeners and clients, so they do not establish an
upstream socket total. The loopback clients bypass QPM, so client admission was
not inferred from these pool-pressure measurements.

## Candidate comparison and review

The paired Rust field mapping and both lifecycle schedules are recorded in the
[candidate comparison](../candidate-resource-comparison.json). It records the
candidate's no-repeat-query result as the pending
`S01-RESOURCE-NATIVE-REPEAT` compatibility deviation. Candidate ownership checks are recorded in the [Q046 follow-up](../q046-ownership-follow-up.md); its explicit-peer lifecycle is candidate-only synthetic UDP evidence, not a DoT parity claim. Independent review and S01 acceptance remain open. These reports do
not grant decision-coverage credit.

Earlier observer iterations were excluded from the comparison: one waited for
the lifetime counter to count disconnected requests, and another treated the
post-release native peer query as an observer failure. The final observer
separates sent request messages from completed lifetime counts and records and
answers the repeated native peer query. The two committed captures use that
final observer and agree on the measured behavior.

Reproduce the two captures from the repository root with:

```sh
tools/reference/capture_original_resource_reporting.sh
```
