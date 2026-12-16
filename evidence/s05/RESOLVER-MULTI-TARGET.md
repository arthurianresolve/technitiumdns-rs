# S05-FORWARD-002 same-priority multi-target reference

The pinned [DnsServer concurrent forwarder path](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/DnsServerCore/Dns/DnsServer.cs#L5640-L5716)
starts same-priority FWD records together and accepts the first NoError,
NXDomain or YXDomain response. The isolated [capture runner](../../tools/reference/ResolverViews/ResolverMultiTarget.cs)
uses the original Advanced Forwarding app to emit two UDP FWD records for
one client view and one name. Both controlled peers must receive the query
before either peer is answered. The first-success, second-success and
first-failure-then-success schedules are pinned in the
[inputs](resolver-multi-target-inputs.json).

The [normalized reference](resolver-multi-target-reference.json) records
two captures of each schedule. Both runs agreed byte for byte after
normalizing original upstream DNS IDs and ephemeral ports. Run directories
`run.qDn6Px` and `run.Ula4Mm` each contain six distinct .NET process IDs.
Their normalized report SHA-256 is
`3312ff38992707316ee63d7e670730989325aadf769f7366df03df8f45987702`.
All six processes loaded DnsServerCore 15.6.2.0,
TechnitiumLibrary.Net 15.2.1.0, DnsServerCore.ApplicationCommon 10.2.0.0
and AdvancedForwardingApp 5.2.0.0 at the SHA-256 digests in the report.
The comparator independently parsed both peer queries, synthetic replies,
and the final client reply; it rejected five changes to peer selection,
peer count, answer, assembly identity and process independence.

| Schedule | Both peers queried | First synthetic reply | Client result |
| --- | --- | --- | --- |
| First peer succeeds | Yes | peer 0 NoError | `192.0.2.11`, TTL 60 |
| Second peer succeeds | Yes | peer 1 NoError | `192.0.2.12`, TTL 60 |
| First peer fails | Yes | peer 0 SERVFAIL, then peer 1 NoError | `192.0.2.12`, TTL 60 |

An initial disposable probe failed with `Wrong question at peer 0` because
the observer assumed the original upstream transaction ID would equal the
client ID. The original resolver chooses separate upstream IDs. The runner
now records and validates each peer's ID independently; the failed probe
stays under ignored `.reference/multi-target-probe/` and received no
acceptance credit.

```sh
bash tools/reference/capture_resolver_views.sh --multi-target
bash tools/reference/capture_resolver_views.sh --multi-target
python3 -B tools/reference/verify_evidence.py
```

The capture script verifies the two pinned source revisions, rebuilds the
original app and runner with .NET 10.0.405, checks the app and loaded
assembly digests, and runs each trial in a fresh network namespace.
Raw captures and server configuration remain ignored under `.reference/`.

This establishes concurrent dispatch and first-success selection for two
same-priority UDP targets. It does not prove loser socket cancellation,
cross-transport behavior, priority ordering, DNSSEC validation, warm cache
behavior or arbitrary failure aggregation. Those remain open for the Rust
candidate and S05 acceptance.
