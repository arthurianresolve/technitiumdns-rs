# S03 transport evidence at source `13a8b0b8`

This cohort binds the optional Linux x86-64 coverage build to source commit
`13a8b0b8f698c9a58c374a890787e612e8f5df36`. The default-feature optimized
`tdnsd` binary is pinned by SHA-256 in [build.json](build.json). Inventory,
mapping, CLI, listener and HTTP records are separate reports with zero accepted
pair credit and an unset critical denominator. The S03 slice remains open.

## Inventory and mappings

The [source inventory](inventory.json.gz) reconciles 185 source files,
25,092 source facts, 82 retained compiler inputs, 79 emitted project files,
3,531 LLVM file records and 3,216 compiled branch occurrences. It records
2,436 spans, 315 named folded records and zero unexplained residuals. Five
function names have multiple coverage mappings; 122 functions have no linked
counter record. Missing counters are not measured zeroes.

The [mapping disposition](mapping-dispositions.json) explains all five
duplicate mapping names and their zero-counter placeholders. It identifies
14 exported branches, three unique physical symbols and two functions with
duplicate physical blocks. The two per-copy attributions remain unresolved.
All accepted pair counts remain zero.

## Isolated observations

The [multi-interface UDP report](multi-interface-udp.json) binds the ordinary
daemon to 16 replies, four daemon processes and two client links; seven
mutation controls are rejected. The [admission CLI report](client-admission-cli.json)
contains four candidate pairs, 26 rejection controls and ten reconstructed
profile/export pairs. The [listener socket report](listener-socket.json)
contains four candidate pairs, 26 rejection controls, 12 raw profile
reconstructions and 24 application/wire observations. The [HTTP physical
report](http-physical.json) covers HTTP/2 and HTTP/3 with 36 raw profiles, 36
ordinary controls, three proposed pairs and 12 rejection controls. Its raw
profiles were reconstructed and cross-checked against LLVM.

These are reproducible observations, not independent review or release
coverage. Proposed pairs, skipped-value proofs, source classification and the
critical denominator remain open. No pair credit transfers from an earlier
binary.

## Reproduction checks

Run these checks in a clean checkout at source `13a8b0b8`. The current `8299c2ca` runtime rejects this cohort because its full-runtime binding changed.

```sh
python3 tools/reference/verify_s03_refresh_inventory.py evidence/s03/current-refresh-13a8b0b8/inventory.json.gz --controls
python3 tools/reference/s03_mapping_dispositions.py
python3 tools/reference/verify_s03_client_admission_cli.py evidence/s03/current-refresh-13a8b0b8/client-admission-cli.json
python3 tools/reference/verify_s03_listener_socket.py evidence/s03/current-refresh-13a8b0b8/listener-socket.json
python3 tools/reference/verify_s03_http_physical.py
```

Retained build outputs, raw captures and profiles stay outside Git. Reconstruct
them before using a checker option that audits raw files.

## Freshness boundary

This cohort records source commit `13a8b0b8`; it is not current-runtime
evidence after `647fc959` changed the vendored DNSSEC implementation. The
current inventory checker rejects the old full-runtime binding. Keep these
observations tied to their measured source until the coverage build and
profiles are recreated for the latest runtime. Pair credit remains zero and
the critical denominator remains unset.
