# Current-source TTL-zero denial pair at `22c13e01`

Two fresh isolated daemon processes replayed the frozen NXDOMAIN and NODATA
schedule against source commit `22c13e01dc336ea75a16a4d84a96a908d3acb51b`.
The recorded daemon SHA-256 is
`1b45cbfe73f307e838511080ebc8b74861ff630cc79516df54f1a68ade6139e8`.
Both reports passed the original-fixture controls and produced 18 recorded
differences from the original observations across 20 client queries.

The [capture runner](../../../tools/reference/capture_native_ecs_zero_denial.sh)
retains raw traces and the daemon under ignored `.reference/` storage. The
published [comparison](comparison.json) and candidate reports contain only
typed synthetic evidence. Independent review remains pending.
