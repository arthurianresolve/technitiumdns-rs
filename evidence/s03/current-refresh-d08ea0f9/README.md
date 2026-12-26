# Transport qualification for the updated resolver

The [build](build.json) and [ordinary UDP control](multi-interface-udp.json)
use the same Linux x86_64 runtime at `d08ea0f9de034a74254faaad5bb28046ffa390a0`.
The [previous inventory](../current-refresh-4ca5ab89/README.md) remains
historical. Its source no longer matched the integrated daemon.

The [inventory](inventory.json.gz) and [summary](summary.json) cover 181 Rust
files, 23,945 source facts, 79 retained compiler inputs and 76 project files
emitted by LLVM. The 3,310 branch records reconcile to 3,008 exported
occurrences and 302 named folds across 2,324 spans. No residuals were
unexplained. All 15 inventory rejection controls passed.

The [mapping audit](mapping-dispositions.json) separated four zero-counter
placeholders from four live mappings with nine branch occurrences. Two
symbols each have two physical copies. All 13 mapping controls passed.
The 120 functions without linked counters remain unmeasured.

| Case | Instrumented | Ordinary | Candidate pairs |
|---|---:|---:|---:|
| [S03-CLIENT-FAIRNESS-001/cli](client-admission-cli.json) | 10 | 10 | 4 |
| [S03-LISTENER-SOCKET-001](listener-socket.json) | 12 | 12 | 4 |
| [S03-HTTP-PHYSICAL-001](http-physical.json) | 36 | 36 | 3 |

All 58 raw profiles reconstructed. The first CLI export looked for the
source in the verification checkout. The compiler recorded the detached
build checkout instead. The repeated campaign supplied that path after
checking its runtime and CLI bytes. All 20 CLI observations passed.

HTTP/2 and HTTP/3 used record 10624 for headers and URIs and 4804 for
completed streamed bodies. An oversized undeclared body returned 413
before the completed-body check. Its upper rejection remains unobserved.
The archived HTTP report passed against its own record identities.

The S03-UDP-DEST-002 ordinary run matched all 16 replies and rejected
seven negative controls. The [paired Q045 comparison](../Q045-REVIEW-HANDOFF.md)
has separate provenance. Independent review remains open. This inventory
adds zero accepted pairs and leaves the critical denominator unset.

## Reproduction

Follow the [build procedure](../current-refresh-4ca5ab89/README.md#reproduction)
at the measured revision with a fresh work directory. Use the updated
collectors and the [HTTP peer dependencies](../http-physical-pairs/README.md).
Set `build_root` to the checkout used by the compiler and `work` to the
absolute build directory. Check binary identities and physical records
before using a new build. Keep raw profiles outside Git.

```sh
dir=evidence/s03/current-refresh-d08ea0f9
binary="$work/target/release/tdnsd"
ordinary="$work/ordinary/debug/tdnsd"
python3 -B tools/reference/verify_s03_refresh_inventory.py "$dir/inventory.json.gz" --work "$work" --controls
python3 -B tools/reference/s03_mapping_dispositions.py --work "$work"
python3 -B tools/transport/multi_interface_udp.py verify "$dir/multi-interface-udp.json"
unshare -Urn python3 -B tools/decision-coverage/s03_client_admission_cli.py "$work/cli" --instrumented "$binary" --ordinary "$ordinary" --build-root "$build_root"
python3 -B tools/decision-coverage/s03_listener_socket.py "$work/listener" --instrumented "$binary" --ordinary "$ordinary"
python3 -B tools/decision-coverage/s03_http_physical.py "$work/http" --instrumented "$binary" --ordinary "$ordinary"
```

For the retained captures, use the actual campaign directories. The CLI
retry used `cli-retry`. Omit the work and binary arguments to check the
submitted reports offline.

```sh
python3 -B tools/reference/verify_s03_client_admission_cli.py "$dir/client-admission-cli.json" --work "$work/cli-retry" --binary "$binary"
python3 -B tools/reference/verify_s03_listener_socket.py --work "$work/listener" --binary "$binary"
python3 -B tools/reference/verify_s03_http_physical.py --work "$work/http"
python3 -B tools/reference/verify_s03_http_physical.py --archived
```
