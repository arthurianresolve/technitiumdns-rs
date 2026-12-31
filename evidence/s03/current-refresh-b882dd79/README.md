# S03 current refresh at `b882dd79`

This cohort binds the reports below to source commit
`b882dd79497292c877fe3583b420f3e412867a69` and the instrumented release
daemon recorded in [`build.json`](build.json). The ordinary debug daemon and
the Rust 1.99.1 and nightly instrumented builds use equivalent runtime source;
the instrumented executable SHA-256 is
`be94763140c7c795cdc37310c979f7259e3c6091c7faed5e02941d41dcf52d14`.

| Evidence | Observed result |
| --- | --- |
| [Inventory](inventory.json.gz) | 3,695 compiled occurrences, 901 branch functions, 2,791 source spans, 0 unresolved LLVM files, 6 ambiguous mapping functions, 127 counterless functions. |
| [Mapping dispositions](mapping-dispositions.json) | Six duplicate names reconciled, 15 exported branches, 13 rejection controls. Physical-copy ownership remains open. |
| [Ordinary UDP destination](multi-interface-udp.json) | 16 replies across four daemon processes and two client links; seven negative controls. |
| [Client admission](client-admission-cli.json) | Four candidate pairs; 26 rejection controls; 10 raw-profile and export reconstructions. |
| [Listener socket matching](listener-socket.json) | Four candidate pairs; 26 rejection controls; 12 raw profiles and 24 application/wire observations reconstructed. |
| [HTTP physical counters](http-physical.json) | Three candidates; 12 rejection controls; 36 raw-profile reconstructions. Streaming oversize coverage remains open. |
| [ECS maximum copies](ecs-maximum-copies.json) | Eight process observations and four raw-profile reconstructions. Zero counter 5977 is limited to the recorded observations. |
| [Quiescence physical copies](quiescence-copies.json) | 48 fresh processes and 24 instrumented profiles. Explicit record 15096 and native record 18273 are isolated; all 12 zero-path controls remain zero. No pair is claimed. |
| [Six-scope release mapping](release-scope-mapping.json) | 889 candidate source spans across six scopes; source classification, ownership and occurrence attribution remain under review. |

These are candidate observations. The cohort grants no accepted pair credit,
does not claim complete critical-decision coverage, and leaves the release
critical denominator and coverage percentage unset. Independent review remains
pending.

## Reproduction

Run from the repository root:

```sh
python3 -B tools/reference/verify_s03_refresh_inventory.py \
  evidence/s03/current-refresh-b882dd79/inventory.json.gz --controls
python3 -B tools/reference/s03_mapping_dispositions.py \
  --inventory evidence/s03/current-refresh-b882dd79/inventory.json.gz \
  --output evidence/s03/current-refresh-b882dd79/mapping-dispositions.json
python3 -B tools/reference/verify_s03_client_admission_cli.py \
  evidence/s03/current-refresh-b882dd79/client-admission-cli.json
python3 -B tools/reference/verify_s03_listener_socket.py \
  evidence/s03/current-refresh-b882dd79/listener-socket.json
python3 -B tools/reference/verify_s03_http_physical.py
python3 -B tools/reference/ecs_maximum_copies.py --verify \
  evidence/s03/current-refresh-b882dd79/ecs-maximum-copies.json
python3 -B tools/reference/verify_quiescence_copies.py --report \
  evidence/s03/current-refresh-b882dd79/quiescence-copies.json \
  --cohort evidence/s03/current-refresh-b882dd79 \
  --work .reference/s03-quiescence-copies-b882dd79-reconciled
python3 -B tools/transport/multi_interface_udp.py verify \
  evidence/s03/current-refresh-b882dd79/multi-interface-udp.json
python3 -B tools/decision-coverage/s03_current_release_scopes.py \
  --binary .reference/s03-current-coverage-b882dd79/target/release/tdnsd \
  --profile .reference/s03-current-coverage-b882dd79/inventory.profdata \
  --inventory evidence/s03/current-refresh-b882dd79/inventory.json.gz \
  --output evidence/s03/current-refresh-b882dd79/release-scope-mapping.json \
  --verify --controls
```

Raw process logs and compressed profiles are retained outside Git under
`.reference/s03-quiescence-copies-b882dd79-reconciled`.
