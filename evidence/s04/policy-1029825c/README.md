# S04 policy and feed replay

The four policy suites at `1029825c` cover 32 cases across
[listener selection](advanced-select-ipv6-decisions.json),
[CNAME guards](cname-guard-decisions.json), [forwarding](forwarding-decisions.json)
and [report mode](report-mode-decisions.json). Replaying the retained profiles
reproduced each file byte-for-byte.

The [18 feed trials](../feed-status/decisions-1029825c.json) use the optimized
daemon from the [S03 inventory](../../s03/current-refresh-1029825c/README.md).
The separate feed replay reproduced both passes. Run
`python3 -B tools/reference/verify_current_policy.py` to check the source
spans, expected outcomes and compiled occurrences. Pair review remains open.
