# Transport and listener replay at `a7330b6f`

Four ordinary Linux daemons returned all 16 expected replies across two
client links for [S03-UDP-DEST-002](multi-interface-udp.json). The checker
rejected all seven negative controls. The [paired Q045 comparison](../Q045-REVIEW-HANDOFF.md)
still needs independent review.

Two reconstructions of the [inventory](inventory.json.gz) for the
[instrumented daemon](build.json) were byte-identical. The [summary](summary.json)
covers 186 Rust files, 25,177 source facts, 82 compiler inputs and 79 emitted
project files. Across 2,442 spans, 3,536 LLVM branch records reconcile to
3,221 occurrences and 315 named folds. The [mapping audit](mapping-dispositions.json)
separated five zero-counter placeholders from five live mappings with 14
branches. Two symbols have duplicate counter blocks. There are 122 functions
without linked counters. Inventory and mapping checks rejected 15 and 13
mutations respectively.

| Case | Reconstructed profiles | Ordinary processes | Candidate pairs | Rejected controls |
|---|---:|---:|---:|---:|
| [S03-CLIENT-FAIRNESS-001/cli](client-admission-cli.json) | 10 | 10 | 4 | 26 |
| [S03-LISTENER-SOCKET-001](listener-socket.json) | 12 | 12 | 4 | 26 |
| [S03-HTTP-PHYSICAL-001](http-physical.json) | 36 | 36 | 3 | 12 |

On this executable, HTTP/2 and HTTP/3 used record 7706 for headers and
URIs and 4926 for completed streamed bodies. An oversized undeclared body
returned 413 before the completed-body check. Its upper rejection remains
unobserved. The [counter lookup](../../../tools/decision-coverage/s03_http_physical.py)
uses the executable digest and rejects unknown images.

Compared with the [previous inventory](../current-refresh-d91aae8d/README.md),
all five additional compiled occurrences came from the
[resolver reply code](../../../crates/tdns-resolver/src/reply.rs).
No branch records remain unexplained. The first CLI attempt used the
previous inventory and stopped at the executable identity check before
any observations. The repeated capture used the new build and inventory.

The [three transport harnesses](../receive-harness-a7330b6f/README.md)
use separate binaries. All eleven pairs above await independent review.
The release denominator and accepted coverage remain open.

## Offline verification

At `faaa2a34`, the [registered checks](../../campaign-inputs.json) repeated
the five checks below and all three harness checks against the same runtime.
The inventory again accounted for all 3,536 records with zero unresolved.
All 15 inventory and 13 mapping rejection controls passed. The 122 functions
without linked counters remain visible for coverage review.

Run the five checks from the repository root with Git history available.
The [harness checks](../receive-harness-a7330b6f/README.md) use separate reports.

```sh
dir=evidence/s03/current-refresh-a7330b6f
python3 -B tools/reference/verify_s03_refresh_inventory.py "$dir/inventory.json.gz" --controls
python3 -B tools/reference/s03_mapping_dispositions.py
python3 -B tools/reference/verify_s03_client_admission_cli.py "$dir/client-admission-cli.json"
python3 -B tools/reference/verify_s03_listener_socket.py
python3 -B tools/reference/verify_s03_http_physical.py
```
