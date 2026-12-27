# Transport and listener replay at `06127c1f`

The [instrumented build](build.json) and [ordinary UDP control](multi-interface-udp.json)
use the same Linux x86_64 runtime. Four ordinary processes returned all 16
expected replies across two client links for S03-UDP-DEST-002. All seven
negative controls were rejected. Q045 remains a separate comparison.

The [inventory](inventory.json.gz) matched a second reconstruction byte for
byte in the producer checkout. Compiler paths in dep-info and LLVM exports
refer to that checkout. The [summary](summary.json) covers 185 Rust files,
25,027 source facts, 82 compiler inputs and 79 emitted project files. All
3,522 LLVM branch records reconcile to 3,209 occurrences and 313 named folds
across 2,431 spans. The [mapping audit](mapping-dispositions.json) separated
five zero-counter placeholders from five live mappings with 14 branches.
Two symbols have duplicate counter blocks. There are 122 functions without
linked counters. The inventory and mapping checks rejected 15 and 13
mutations respectively.

| Case | Reconstructed profiles | Ordinary processes | Candidate pairs | Rejected controls |
|---|---:|---:|---:|---:|
| [S03-CLIENT-FAIRNESS-001/cli](client-admission-cli.json) | 10 | 10 | 4 | 26 |
| [S03-LISTENER-SOCKET-001](listener-socket.json) | 12 | 12 | 4 | 26 |
| [S03-HTTP-PHYSICAL-001](http-physical.json) | 36 | 36 | 3 | 12 |

The previous CLI spans and HTTP record IDs failed the source and mapping
checks. The [CLI conditions](../../../crates/tdnsd/src/main.rs#L413-L416)
now start at line 413. HTTP/2 and HTTP/3 used record 8907 for headers and
URIs and 4937 for completed streamed bodies. An oversized undeclared body
returned 413 before the completed-body check. That upper rejection remains
unobserved. Partial runs interrupted by temporary storage exhaustion were
excluded. The repeated captures and raw audits above passed.

The [previous cohort](../current-refresh-d08ea0f9/README.md) retains its own
digest. The [receive](../receive-harness-1e53ee8f/README.md) and
[egress and TLS](../release-harness-06127c1f/README.md) harnesses have
separate binaries. Independent review, the critical denominator and accepted
coverage remain open.
