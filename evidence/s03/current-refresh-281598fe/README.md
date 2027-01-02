# S03 current-source transport cohort at `281598fe`

This cohort binds the reports below to source commit
`281598fe1f5f2bb9f3fd38c091adaf248534b2d4`. The hosted capture workflow
completed successfully in [run 53111837642](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/53111837642).
The captured instrumented daemon is recorded in [`build.json`](build.json). The
source inventory and map were later regenerated from that run's retained build,
profile, LLVM export, and pinned source snapshot with the updated syntax parser.

| Evidence | Observed scope |
| --- | --- |
| [Release inventory](inventory.json.gz) | 3,700 compiled occurrences, 901 branch functions, 2,796 source spans, zero unresolved LLVM files, six ambiguous mapping functions, and 127 counterless functions. |
| [Mapping dispositions](mapping-dispositions.json) | Current-source mapping dispositions; source, format, and mapping review remains pending. |
| [Six-scope release mapping](release-scope-mapping.json) | 889 candidate source spans across all six S03 scopes; source classification, ownership, occurrence attribution, and the critical denominator remain open. |
| [Multi-interface UDP](multi-interface-udp.json) | Current-source wildcard destination and listener-isolation observations. |
| [Client admission](client-admission-cli.json) | 20 process observations and four candidate condition pairs. |
| [Listener socket matching](listener-socket.json) | 24 application/wire observations and four candidate condition pairs. |
| [HTTP physical counters](http-physical.json) | 72 observations and three candidate condition pairs. |
| [ECS maximum copies](ecs-maximum-copies.json) | Eight process observations. |
| [Quiescence physical copies](quiescence-copies.json) | 48 process observations, including 24 instrumented profiles. |

The parser now inventories Rust expressions passed to unqualified `format!`
while leaving the macro expansion and other macro token languages unresolved.
That exposes the exact `if answer.secure` source condition at
`crates/tdns-resolver/src/reply.rs:724` and changes the release crosswalk's
unmapped condition-fact count from one to zero. This is source classification;
it adds no coverage or pair credit.

The ECS, listener, and quiescence normalized reports' inventory and mapping
digests, the client admission report's inventory digest, and the HTTP report's
mapping digest are bound to this regenerated cohort. Their captured source and
executable bindings remain unchanged. The ECS function mapping and recorded
physical blocks are unchanged; the client admission, listener, quiescence, and
HTTP validators recheck their compiled sites and counts against the new map.
These metadata rebinds do not replay private raw profiles; raw-profile replay
and independent review remain open.

After the exact S01 `cfg(test)` source exception was added to the shared source
policy, this cohort's recorded checker digests and inventory references were
rebound to that committed helper revision. The source inventory, retained
compiler inputs, counts, and compiled observations are unchanged; this update
does not add coverage or pair credit.

These are candidate observations. The reports claim zero accepted pair credit;
the release critical denominator and coverage percentage remain unset.
Independent source, mapping, observer, and evidence review remains pending.
The release-scope map has 1,299 candidate site memberships, 58 shared S03/S05
source files, and 1,040 source sites pending owner review. Its source-site
crosswalk identifies 1,349 exact condition-fact candidates, 829 exact
decision-fact candidates, 1,447 sites with only enclosing or nested condition
facts, and zero sites without a condition-fact candidate. These are mapping
observations, not critical-coverage counts.
See the [S03 decision record](../DECISIONS.md).
