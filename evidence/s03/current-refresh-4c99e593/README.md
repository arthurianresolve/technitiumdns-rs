# S03 current-source transport cohort at `4c99e593`

This cohort binds a fresh optimized condition-instrumented daemon, the Rust
source inventory, six-scope release mapping, and current transport observations
to source commit `4c99e593ba62dc68d7498b0ff6dd762ca466fd0d`. The hosted capture
workflow passed in [run 53265336822](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/53265336822).
The run replayed the inventory from raw build inputs and repeated that check
against the retained downloadable artifact.

| Evidence | Observed scope |
| --- | --- |
| [Release inventory](inventory.json.gz) | 3,700 compiled occurrences, 901 branch functions, 2,796 source spans, zero unresolved LLVM file records, six ambiguous mapping functions, and 127 counterless functions. |
| [Mapping dispositions](mapping-dispositions.json) | Six duplicate names retain separate CFG records and explain their zero-CFG placeholders; four symbols still have duplicate physical counter blocks. |
| [Six-scope release mapping](release-scope-mapping.json) | 889 candidate source spans across 1,299 scope memberships. Source classification, ownership, occurrence attribution, and the critical denominator remain open. |
| [Multi-interface UDP](multi-interface-udp.json) | Current-source wildcard destination and listener-isolation observations. |
| [Client admission](client-admission-cli.json) | 20 process observations and four candidate condition pairs. |
| [Listener socket matching](listener-socket.json) | 24 application/wire observations and four candidate condition pairs. |
| [HTTP physical counters](http-physical.json) | 72 observations and three candidate condition pairs. |
| [ECS maximum copies](ecs-maximum-copies.json) | Eight process observations. |
| [Quiescence physical copies](quiescence-copies.json) | 48 process observations, including 24 instrumented profiles. |

The six-scope map records 1,040 shared sites awaiting owner review, 15
functions with an open primary owner, three candidate relocations, and 19
transport files containing functions without current anchors. It maps all
2,796 compiled source spans and leaves 584 sites outside the selected S03
review paths. These are source and ownership crosswalks, not an accepted
critical denominator. Every cohort report grants zero accepted pair credit;
the release denominator and coverage percentage remain unset.

The verifier now binds the parser executable digest to the retained build and
replays the exact retained executable. Raw inventory reconstruction and all
15 inventory rejection controls passed. Raw ELF mapping reconstruction and
all 13 mapping-disposition rejection controls passed. The release-scope map's
16 rejection controls passed in the hosted workflow. Current report checks
also pass for admission, listener, HTTP, ECS, and quiescence. These checks do
not replace independent source, scope, occurrence, observer, and pair review.

For downloaded artifact replay, supply the retained build directory produced
by the hosted run:

```sh
python3 -B tools/reference/verify_s03_refresh_inventory.py \
  evidence/s03/current-refresh-4c99e593/inventory.json.gz \
  --work PATH_TO_RETAINED_S03_BUILD --relocated-artifact --controls
python3 -B tools/reference/s03_mapping_dispositions.py \
  --work PATH_TO_RETAINED_S03_BUILD \
  --inventory evidence/s03/current-refresh-4c99e593/inventory.json.gz \
  --output evidence/s03/current-refresh-4c99e593/mapping-dispositions.json
```

See the [S03 decision record](../DECISIONS.md) and [functional exit record](../EXIT.md).
