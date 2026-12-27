# Transport and listener replay at `d91aae8d`

Four ordinary Linux daemons returned all 16 expected replies across two
client links for [S03-UDP-DEST-002](multi-interface-udp.json). The checker
rejected all seven negative controls. The [paired Q045 comparison](../Q045-REVIEW-HANDOFF.md)
still needs independent review.

Two reconstructions of the [inventory](inventory.json.gz) for the
[instrumented daemon](build.json) were byte-identical. The [summary](summary.json)
covers 186 Rust files, 25,147 source facts, 82 compiler inputs and 79 emitted
project files. Across 2,436 spans, 3,531 LLVM branch records reconcile to
3,216 occurrences and 315 named folds. The [mapping audit](mapping-dispositions.json)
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

The [previous inventory](../current-refresh-13a8b0b8/README.md) retains its
own executable and the [earlier inventory](../current-refresh-06127c1f/README.md)
retains its own counter locations. The [three transport harnesses](../receive-harness-d91aae8d/README.md)
use separate binaries. All eleven pairs above await independent review.
The release denominator and accepted coverage remain open.
