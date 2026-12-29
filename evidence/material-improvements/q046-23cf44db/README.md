# Further Q046 schema-7 pair after the body-repair changes

Two fresh locked/offline Rust 1.99.1 captures at
`23cf44dbb7ccd10f9e5a229abd04176d043955c4` repeat the configured UDP/DoT,
iterative rejoin, silent warm reads, same-stream reuse and deadline schedules.
Each capture checks 42 lifecycle samples. The
[comparison](candidate-resource-comparison.json) matches all 13 original field
mappings, retains 25 candidate-only owner fields, and rejects 63 candidate
controls plus the retained original's 14 controls. The
[executions](executions.json) and [qualification](qualification.json) preserve
actual commands, isolated process/namespace identities, compiler, profile,
lockfile, retained binary and log digests. Cargo compiled the ordinary daemon
for the first trial and reused locked dependencies; no clean-build claim is made.

The earlier current-source rejection at the vendored resolver manifest is
retained by log digest. It was resolved with fresh observations, without a
source-policy exception. The [former dab34453 pair](../q046-dab34453/README.md)
is archived byte-for-byte, and the original observations are unchanged.

A concurrent `dev` update supplied another fresh pair at `bb7b3d53`. Its
[current registration](../candidate-resource-comparison.json) is preserved;
this further pair remains separate. Current committed runtime inputs match
this pair's producer. All four captures agree on the existing stable lifecycle
and ownership projection after excluding the differing source commit and
executable digest. Sampled process RSS/descriptors and bounded iterative release
timing retain their existing comparison treatment; their raw measurements stay
in each report. This comparison does not hide owner differences or qualify a
performance result.

```sh
python3 -B tools/reference/compare_q046_resource_reporting.py \
  evidence/material-improvements/q046-23cf44db/candidate-resource-report-a.json \
  evidence/material-improvements/q046-23cf44db/candidate-resource-report-b.json \
  --original evidence/material-improvements/original-resource-reporting/observations.json \
  --original-comparison evidence/material-improvements/original-resource-reporting/comparison.json \
  --output-dir /var/tmp/tdns-q046-23cf44db-replay --controls
python3 -B tools/reference/verify_q046_current.py
```

Seventy-three focused Python tests passed before reconciliation. Only normalized
synthetic reports are committed; private logs and binaries remain outside Git.
Unsigned/default-feature source qualification does not cover DoH resource
counterparts, signed-load residency, remaining DNSCrypt/QUIC owners, MC/DC,
independent review or S01 acceptance.
