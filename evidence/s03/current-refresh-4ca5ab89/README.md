# Transport qualification after the resolver accounting change

The default Linux x86_64 daemon at `4ca5ab89acfebf3b933d8e417f4d42776ea45628`
includes the resolver and daemon changes from `02bb63aa`. The offline verifier
correctly rejected the [earlier inventory](../current-refresh-1773846f/README.md)
after the integrated forwarder replay passed. Both builds below use the same
source revision. Capture and verification tools are bound separately.

## Inventory and observations

The [build](build.json), [summary](summary.json) and [inventory](inventory.json.gz)
record 177 Rust source files, 23,337 source facts, 78 retained compiler inputs
and 75 project files emitted by LLVM. All 191 emitted project and vendor file
records matched the unfiltered export. The 3,244 project branch records reconcile
to 2,945 exported occurrences and 299 named folds across 2,262 spans. There
were zero unexplained residuals. The 120 functions without linked counters
remain unmeasured.

The [ELF mapping review](mapping-dispositions.json) distinguishes four zero-CFG
placeholders and four live mappings with nine branch occurrences. Two symbols
have two physical blocks each. Every profile belongs to one executable.
Each campaign ran twice with a fresh process for every role and case.

| Case | Instrumented | Ordinary | Candidate pairs |
|---|---:|---:|---:|
| [S03-CLIENT-FAIRNESS-001/cli](client-admission-cli.json) | 10 | 10 | 4 |
| [S03-LISTENER-SOCKET-001](listener-socket.json) | 12 | 12 | 4 |
| [S03-HTTP-PHYSICAL-001](http-physical.json) | 36 | 36 | 3 |

All 58 raw profiles reconstructed. For HTTP/2 and HTTP/3, GET and POST
header checks use record 11186. Completed streamed bodies use 4804.
The oversized undeclared body returns 413 before either copy runs. Its
missing upper-bound outcome remains open. The archived 1773846f profiles
still reconstruct against their own executable and record numbers.

[S03-UDP-DEST-002](multi-interface-udp.json) was the Rust-only inventory-seed
run at `4ca5ab89`. It used four ordinary daemon processes across two isolated
links. All 16 replies matched the destination, interface and policy
expectations, including equal IPv6 link-local addresses. Seven negative
controls were rejected. The pinned-original comparison was added later in the
[historical paired Q045 report](../multi-interface-udp/paired-interface-report.json)
and repeated on `b044931f` in the
[current-source report](../multi-interface-udp/paired-interface-report-current.json).
Both reports preserve the observed C# link-local endpoint variation and leave
independent review open.

These results grant zero accepted pairs. The critical denominator and MC/DC
percentage remain unset. The earlier ledgers retain their original scope.

## Reproduction

Use the repository root, Rust 1.99.1, the optional nightly-2026-11-09 LLVM
tools, Linux user/network namespaces and the HTTP peer versions in the
[HTTP procedure](../http-physical-pairs/README.md). Keep work directories
outside Git. Use a new directory for each build and capture. The default
offline checks use the submitted reports.

```sh
dir=evidence/s03/current-refresh-4ca5ab89
python3 -B tools/reference/verify_s03_refresh_inventory.py "$dir/inventory.json.gz" --controls
python3 -B tools/reference/s03_mapping_dispositions.py
python3 -B tools/transport/multi_interface_udp.py verify "$dir/multi-interface-udp.json"
python3 -B tools/reference/verify_s03_client_admission_cli.py "$dir/client-admission-cli.json"
python3 -B tools/reference/verify_s03_listener_socket.py
python3 -B tools/reference/verify_s03_http_physical.py
python3 -B tools/reference/verify_s03_http_physical.py --archived
```

For a new measurement, set `work` to an unused absolute directory. Use
the measured runtime and the updated tools. The ordinary capture records
the actual checkout revision. Keep both roles on the same commit.

```sh
python3 -B tools/decision-coverage/s03_build_inventory.py "$work"
CARGO_TARGET_DIR="$work/parser-target" cargo +1.99.1 build --locked --offline \
  --manifest-path tools/decision-coverage/source-inventory/Cargo.toml
python3 -B tools/decision-coverage/s03_refresh_inventory.py "$work" "$work/inventory.json.gz"
python3 -B tools/reference/verify_s03_refresh_inventory.py "$work/inventory.json.gz" --work "$work" --controls
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR="$work/ordinary" \
  python3 -B tools/transport/multi_interface_udp.py capture "$work/udp"
```

Rebuilds can change paths, profile addresses and binary digests. Check the
new ELF records and both image identities before selecting a new cohort in
`tools/reference/s03_cohort.py`. Preserve the previous reports. For the
matching retained builds, use the raw audit commands below.

```sh
binary="$work/target/release/tdnsd"
python3 -B tools/reference/s03_mapping_dispositions.py --work "$work"
python3 -B tools/reference/verify_s03_client_admission_cli.py "$dir/client-admission-cli.json" --work "$work/cli" --binary "$binary"
python3 -B tools/reference/verify_s03_listener_socket.py --work "$work/listener" --binary "$binary"
python3 -B tools/reference/verify_s03_http_physical.py --work "$work/http"
```
