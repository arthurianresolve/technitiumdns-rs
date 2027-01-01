# S03 current-source transport cohort at `281598fe`

This cohort binds the reports below to source commit
`281598fe1f5f2bb9f3fd38c091adaf248534b2d4`. The hosted capture workflow
completed successfully in [run 53111837642](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/53111837642).
The captured instrumented daemon is recorded in [`build.json`](build.json).

| Evidence | Observed scope |
| --- | --- |
| [Release inventory](inventory.json.gz) | 3,700 compiled occurrences, 901 branch functions, 2,796 source spans, zero unresolved LLVM files, six ambiguous mapping functions, and 127 counterless functions. |
| [Mapping dispositions](mapping-dispositions.json) | Current-source mapping dispositions; source, format, and mapping review remains pending. |
| [Multi-interface UDP](multi-interface-udp.json) | Current-source wildcard destination and listener-isolation observations. |
| [Client admission](client-admission-cli.json) | 20 process observations and four candidate condition pairs. |
| [Listener socket matching](listener-socket.json) | 24 application/wire observations and four candidate condition pairs. |
| [HTTP physical counters](http-physical.json) | 72 observations and three candidate condition pairs. |
| [ECS maximum copies](ecs-maximum-copies.json) | Eight process observations. |
| [Quiescence physical copies](quiescence-copies.json) | 48 process observations, including 24 instrumented profiles. |

These are candidate observations. The reports claim zero accepted pair credit;
the release critical denominator and coverage percentage remain unset.
Independent source, mapping, observer, and evidence review remains pending.
The last six-scope release mapping is retained separately and is not current
for this source revision; see the [S03 decision record](../DECISIONS.md).
