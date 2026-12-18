# S05-STALE-002: TTL-zero scoped denial during stale refresh

Status: Rust candidate correction and paired pinned-original capture reviewed
separately. Matched Rust daemon replay, behavioral adjudication and integrated
acceptance remain required. Q027 and S05 remain open.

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
This is a measured **retained-state difference**, even though the next client
may be functionally similar; the matched Rust daemon replay remains unmeasured.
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

Next evidence: replay the same captured client queries and peer responses
twice through the Rust daemon, compare replies and peer work, adjudicate the
retained-state difference independently and rerun current integrated S05
acceptance before approving Q027 or the deviation.
