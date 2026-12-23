# S05-STALE-002: TTL-zero scoped denial during stale refresh

## Integrated replay at `68700e9`

The [first run](resolver-ecs-zero-denial-native-current-68700e9/candidate-a.json)
and [repeat](resolver-ecs-zero-denial-native-current-68700e9/candidate-b.json)
replayed unsigned UDP NXDOMAIN and NODATA against the [pinned observations](resolver-ecs-zero-denial-reference.json).
The [comparison](resolver-ecs-zero-denial-native-current-68700e9/comparison.json)
rejected nine controls. Each run reproduced the 18 differences in the table
[below](#integrated-replay-at-bee5a1e). Peer counts stayed `[1, 1, 1, 1, 0]`
for each scenario.

Two [cache observers](resolver-ecs-zero-denial-native-current-68700e9/cache.json)
checked 16 publications in total. Both denials removed the covering /16 A
without caching the denial. The disjoint /24 stayed warm. The
[later signed scoped comparison](signed-zero-denial/README.md) repeats both
denial types, ECS families and validation settings. Independent review of
both deviations remains open.

The [encrypted extension](encrypted-zero-denial/README.md) adds 288
original/stock/observer processes over default, conditional and named
DoT/DoH2 routes. Live default and competing-rule controls accompany the
signed scope refreshes. The original TTL, ECS and retained-state differences
remain pending independent review.

The [IPv6 upstream extension](ipv6-encrypted-zero-denial/README.md) repeats
the signed DoT and DoH/2 schedules with physical IPv6 socket observations.
The clients still use IPv4. Both ECS address families are covered.

## Integrated replay at `bee5a1e`

For Q027 and Q043, two stock daemons and two disposable instrumented daemons
replayed the unsigned UDP NXDOMAIN and NODATA schedules in four separate
loopback-only Linux network namespaces. The [first run](resolver-ecs-zero-denial-native-current-bee5a1e/candidate-a.json)
and [repeat](resolver-ecs-zero-denial-native-current-bee5a1e/candidate-b.json)
used Rust 1.99.1, the locked default-feature build and the same
[pinned Technitium observations](resolver-ecs-zero-denial-reference.json).
Each stock process handled ten client queries. Each schedule produced peer
counts `[1, 1, 1, 1, 0]`. The [comparison](resolver-ecs-zero-denial-native-current-bee5a1e/comparison.json)
rejected all nine controls and reproduced the 18 differences at `67341aa`.

| Field | Technitium | Rust | Differences per replay |
| --- | --- | --- | ---: |
| Client ECS source prefix | /24 | /25 | 8 |
| Peer query DO | Clear | Set | 8 |
| Denial SOA TTL | 30 | 0 | 2 |

The separate [cache observations](resolver-ecs-zero-denial-native-current-bee5a1e/cache.json)
matched the stock replies and peer work. Each observer checked eight
publications and rejected six controls. Both denials removed the covering
/16 A without storing an exact negative entry. The disjoint /24 remained
warm. The next covered read fetched `192.0.2.99` and the disjoint read
returned `192.0.2.113` without another peer query.

The first observer build reused the stock executable from a shared Cargo
target and produced no cache observations. That attempt was excluded.
Cleaning the resolver package and rebuilding the instrumented worktree
produced a distinct executable for both successful runs. The
[workflow](../../.github/workflows/denial-replay.yml) documents the build
and capture steps. To check the published stock pair offline, run

```sh
python3 -B tools/reference/replay_native_ecs_zero_denial.py --verify-export evidence/s05/resolver-ecs-zero-denial-native-current-bee5a1e
```

The [full verifier](../../tools/reference/verify_evidence.py) also checks
the observer source, binary and stock-report bindings. Earlier reviews
apply to their recorded revisions. Signed scoped denials, independent
review of both deviations and integrated S05/S06 acceptance remain open.

## Original correction

The native resolver previously invalidated overlapping ECS covering entries
when a positive refresh had TTL zero, but left them eligible when the refresh
was a valid NXDOMAIN or NODATA with a covering SOA. A later client could
therefore receive an older broad A answer that contradicted the newer denial.
The correction applies the same invalidation to accepted negative answers
with a covering SOA. The TTL-zero denial is returned to its waiting client
and is never inserted into the cache. Disjoint scopes and RFC 7871 exact-source
entries remain intact. An empty NOERROR without a covering SOA does not evict
the older answer.

The [regression](../../crates/tdns-resolver/src/pool/tests.rs) exercises
NXDOMAIN, NODATA and CNAME-terminal NXDOMAIN with both fresh and stale broad
entries. It checks the unproven empty-NOERROR control and retained disjoint and
exact-source entries. The baseline `ef77f37ec7757bc46e643e6716f890db47ce5aab`
failed at `NXDomain, cname=false`; correction
`9c612d61bd9a9cca1fd0100dc19361bc16ca8a55` passed the same six-case
test. The ignored reproduction logs are retained at
`.reference/q027-zero-denial-pre-fix.YodPUr/` with SHA-256
`20c44f84761af53e46072b4337eae0c32139ad413bba61f57f60462fae15dcd0`
for `pre-fix.log` and
`8641b8808fcaca7015b33297b500ad923ec913b25566bd0133b1949e68682fa7`
for `post-fix.log`. The baseline archive used the same regression test against
the baseline source; its `pool.rs` and `reply.rs` blobs match that commit.
An independent code review found no defect in the narrow correction, and a
fresh Rust 1.99.1 run passed the focused test. The reviewer did not count an
earlier `--exact` invocation that selected zero tests.

Run the corrected focused test with:

```sh
cargo +1.99.1 test --locked --offline -p tdns-resolver --lib s05_stale_002_zero_ttl_denial_invalidates_overlapping_stale_scope -- --nocapture
```

[RFC 2308 §5](https://www.rfc-editor.org/rfc/rfc2308.html#section-5) bounds
negative cache lifetime by the SOA TTL and SOA.MINIMUM; a TTL-zero denial has
no reusable lifetime. [RFC 8767 §4](https://www.rfc-editor.org/rfc/rfc8767.html#section-4)
describes refreshing cache state after a successful answer, while stale data
is retained for refresh failures. Applying that to overlapping ECS scopes is
an engineering inference, not a quoted protocol requirement.
[RFC 7871 §7.4](https://www.rfc-editor.org/rfc/rfc7871.html#section-7.4)
notes that ECS negative-answer behavior has interoperability ambiguity. The
chosen invalidation rule is registered as a **pending compatibility
deviation**.

## Pinned original observation

The [synthetic inputs](resolver-ecs-zero-denial-inputs.json) prime a broad
`198.51.0.0/16` A with TTL 1 and a disjoint `203.0.113.0/24` A with TTL 60.
After 1.1 seconds, an in-scope `/25` client receives either NXDOMAIN or NODATA
from a peer that supplies a covering `example` SOA with TTL 0 and MINIMUM 0.
The next covered read offers A99 from the peer, while a disjoint read offers
A114 if it leaves cache. Two independent .NET 10 reference processes each ran
both variants in isolated network namespaces, with a working peer observer.
The [typed report](resolver-ecs-zero-denial-reference.json) records process
identities, source and loaded-assembly digests, packet hashes, typed replies,
direct cache state and peer work. Exact capture JSONL stays ignored under
`.reference/resolver-ecs-zero-denial-runs/run.xM5lK9/`.

| Observation | NXDOMAIN | NODATA |
|---|---|---|
| Peer denial | RCODE 3, SOA TTL/MINIMUM 0 | RCODE 0, SOA TTL/MINIMUM 0 |
| First client denial | RCODE 3, SOA TTL 30, ECS `/24` | RCODE 0, SOA TTL 30, ECS `/24` |
| Retained scoped record | `/24` `NegativeCache`, original TTL 0, stale, current TTL 30 | Same, with `NoError` special RCODE |
| Direct cache before covered read | Fresh miss; stale read selects old broad A16 with EDE 3 | Same |
| Next covered read | Refetches A99; one peer request | Same |
| Disjoint read | A113 remains warm; zero peer requests | Same |

Both processes yielded peer counts `[1, 1, 1, 1, 0]` in each variant and
reported an empty cache after each scenario flush. The original retains the
expired negative special record and broad stale A until the covered refetch,
while the Rust in-process correction removes overlapping cached entries.
This is a measured **retained-state difference** between the original direct
cache and Rust's in-process regression. The separate Rust daemon's cache
metadata was not observed.

The comparator independently decodes DNS flags, SOA fields, ECS, EDE, cache
tags and peer packets. Twelve targeted mutations were rejected, and an
independent altered-assembly SHA-256 caused the runner to abort before
capture. The archived original runner is bound to the `dd1e383` base plus
the two explicit source overlays and pinned S00/S04 reference assemblies.

Reproduce the original capture and comparison with:

```sh
bash tools/reference/capture_resolver_ecs_zero_denial.sh
```

The original's stale direct selection is consistent with the pinned
`DnsCache.CacheResponse` construction of a TTL-zero negative special record
and `CacheZone.QueryRecords` scope selection. This is a source-supported
explanation of the measured result, not a substitute for the observation.

## Matched Rust daemon replay

The [historical source-bound pair](resolver-ecs-zero-denial-native/comparison.json)
was captured at `6a8cc8c305c42cab49d9b1e4d829ca470e9b176e`. The prior
[archived pair](resolver-ecs-zero-denial-native-current/comparison.json)
was captured at `b32c08ba27d53cb252e9055f2ae8c151f4902b40` and remains
unchanged as historical evidence. The [intermediate pair](resolver-ecs-zero-denial-native-current-29bcf53/comparison.json)
was captured at `29bcf537eca938eadd5cf5df5a407d1569aa1d4c` after isolating
live replay helpers. A later [historical pair](resolver-ecs-zero-denial-native-current-0efd006/comparison.json)
was recaptured at `0efd006cb78190e1b488c7e7ff7f35d965c6a66c` after restoring
the digest-pinned helper file and routing live checks through the dedicated
forwarding observer. Both runs used two fresh daemon processes. That historical
source map and crate tree OID validate against committed source; the daemon
executable digest remained unchanged. The typed comparison preserves all
measured TTL, ECS and upstream DO differences. These records retain their
original source identities.

### Historical candidate at `c0f66df`

The [candidate pair](resolver-ecs-zero-denial-native-current-c0f66df/comparison.json)
records source `c0f66dfd6dca8a2be1fc4642aefad979ccf29622` and stock daemon
processes 2010448 and 2010662. Targeted verification passed the current-source
typed comparison, both separate raw-capture bindings and nine comparator
controls. Both NXDOMAIN and NODATA schedules retain peer counts
`[1, 1, 1, 1, 0]` and the previously recorded client TTL, ECS-source and
outbound DO differences.

Two [disposable cache-observer runs](resolver-ecs-zero-denial-native-current-c0f66df/cache.json)
used processes 2017539 and 2017554. Their eight publication snapshots agree,
and the cache verifier passed six controls per run. After each TTL-zero denial
publication, the old broad `198.51.0.0/16` entry is absent, the disjoint
`203.0.113.0/24` entry remains fresh, and no exact negative entry, failure or
flight remains. The covered refetch then publishes `198.51.100.0/24` alongside
the disjoint entry. The observer records the stock-report, probe and
instrumented-binary digests separately from the clean daemon.

This supplies direct publication-state evidence for these two unsigned native
UDP schedules. The clean daemon reports remain observations of replies and
peer work. Other routes, signing states, views and observation points remain
outside this cache-state claim. Full source-fresh S05 evidence verification
and independent behavioral adjudication remain pending; this candidate does
not extend the earlier acceptance record.

The exporter retains `raw-a.json` and `raw-b.json` per process. Keep them and
the original capture under ignored `.reference/` paths as described in the
[capture guide](../../tools/reference/README.md#q027-ttl-zero-ecs-denial-replay).
Only reviewed typed reports and the separately reviewed cache record belong
in the versioned evidence set.

### Historical wire comparison

At the historical source commit, the
[portable candidate A](resolver-ecs-zero-denial-native/candidate-a.json) and
[independent candidate B](resolver-ecs-zero-denial-native/candidate-b.json)
replayed the exact ten frozen client queries and eight original peer response
templates in separate loopback-only namespaces and daemon processes (PIDs
647032 and 647262). The [comparison](resolver-ecs-zero-denial-native/comparison.json)
records the source and binary SHA-256, typed replies, peer work and nine
rejected mutation controls. The original and Rust both returned A16, A113,
the denial, A99 and warm A113 in each scenario with peer counts
`[1, 1, 1, 1, 0]`. Client response flags matched across all ten rows.

The differences are the original client denial SOA TTL 30 versus Rust 0,
original cold client ECS source `/24` versus Rust `/25`, and original peer
DO=0 versus Rust DO=1 on four peer queries per scenario. The DO difference
follows Rust's shared signed-data cache path; this fixture's peer replies
contain no signatures. Rust's denial TTL preserves the peer's zero lifetime
and avoids advertising reuse. The historical clean-daemon replay establishes
the next-read effect without exposing cache metadata. The `c0f66df` candidate's
disposable publication observer narrows that state gap for the two schedules
above. Individual compatibility adjudication remains pending.

The historical ignored raw runs and retained daemon executable remain under
`.reference/native-ecs-zero-denial-runs/capture.IACpQx/`. Public A/B SHA-256
are `8915842eb21c8180c0d58fe1a97946876e318181c2674db4b6287b07337dbf60`
and `75dde84fd55355095f1d6f099f459c22923f40cf3953fb940a594b89d2b7ddd3`;
the pair SHA-256 is `84e48b39fc8bc1b14392302081df54bdcb22eda5fdc3ff460981bd3f1aa00500`.
An independent reviewer reran the historical raw comparison and portable offline
verification, checked the binary and source digests and found no evidence
integrity defect. Reproduce the Rust capture and export using the
[reference instructions](../../tools/reference/README.md#q027-ttl-zero-ecs-denial-replay).

The `c0f66df` typed comparison, raw-capture checks and cache publications
remain historical evidence. Individual TTL, ECS-source, DO-bit and
retained-state adjudications remain open.

The historical [integrated candidate run](INTEGRATION-2026-12-18-8E0773D.md)
passed the zero-denial evidence verifier, then stopped at the DNSSEC matrix
for separately recorded DO/signature and iterative authority/OPT differences.
It does not accept this deviation or S05. Independently adjudicate the client
TTL, ECS source, DO-bit and retained-state differences before approving Q027
or the deviation.

## Historical candidate at `1dae11e`

The [new source-bound pair](resolver-ecs-zero-denial-native-current-1dae11e/comparison.json) and [cache observations](resolver-ecs-zero-denial-native-current-1dae11e/cache.json) record the runtime at that revision. Both clean and instrumented process pairs passed; see the [refresh record](NATIVE-TLS-AND-S05-REFRESH-1DAE11E.md). This adds no behavioral approval or wider cache-state coverage.

The [later `fc8a9ac` pair](resolver-ecs-zero-denial-native-current-fc8a9ac/comparison.json)
and [cache record](resolver-ecs-zero-denial-native-current-fc8a9ac/cache.json)
record the checks after the DNSKEY verifier correction. See
the [refresh record](PQ-DNSSEC-AND-S05-REFRESH-FC8A9AC.md). The previous
pair remains historical evidence; individual review and broader cache-state
coverage remain open.

## Historical wire pair at `f689781`

The [archived pair](resolver-ecs-zero-denial-native-current-f689781/comparison.json)
binds to `f6897816d3a06a0ceb04c12195670e1df2a0b302`. Two fresh
isolated daemon processes (PIDs 2790654 and 2790870) each replayed ten client
queries and eight peer reply templates. The comparison rejected all nine
mutation controls. It records the same 18 field differences as the previous
pair: client ECS source `/24` versus `/25`, outbound peer DO clear versus set,
and the client denial SOA TTL 30 versus 0. The daemon executable SHA-256 is
`e6f52e4cd748c392b31229740bd43c25abbf4a0bf75780d9a878ffc8b8e228f9`.

The verifier checks both `63f278f` and `f689781` against their archived
sources. The pair does not observe direct cache metadata, approve any
compatibility deviation, or extend S05 acceptance. The independent review and
the broader cache-state and integrated S05/S06 gates remain open.

## Cache publications at `67341aa`

Two stock daemons and two instrumented daemons each ran both unsigned UDP
schedules. For both NXDOMAIN and NODATA the TTL-zero SOA removed the older
covering /16 A. At that publication only the disjoint /24 A remained. The
next covered read fetched A99, and the disjoint read returned A113 without a
peer query. All four daemons agreed on the typed wire outcomes and peer
counts. The two instrumented processes produced 16 publications in total.
The replay also checks the observer source overlay against the measured
revision and requires four distinct daemon PIDs. The original's stale
retention and TTL differences still require independent review.
[Stock comparison](resolver-ecs-zero-denial-native-current-67341aa/comparison.json) ·
[Cache publications](resolver-ecs-zero-denial-native-current-67341aa/cache.json)
