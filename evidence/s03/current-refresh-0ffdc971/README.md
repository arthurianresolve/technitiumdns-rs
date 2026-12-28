# S03 transport replay at `0ffdc971`

The [inventory](inventory.json.gz) binds the instrumented Linux x86-64 daemon
to its [build](build.json). The [summary](summary.json) counts 3,378 compiled
condition occurrences in 828 branch functions. All LLVM file records resolved.
[Six ambiguous mappings](mapping-dispositions.json) and 128 counterless
functions still need review. The inventory and 15 rejection controls passed
reconstruction from the raw build and exports.

The [ordinary Rust 1.99.1 replay](multi-interface-udp.json) checked all 16
replies on two interfaces. Rebuilding the instrumented profiles verified
[10 admission runs](client-admission-cli.json), [12 listener runs](listener-socket.json),
[36 HTTP runs](http-physical.json) and [four ECS profiles](ecs-maximum-copies.json).
The [quiescence check](quiescence-copies.json) kept the two physical counter
blocks separate across 24 instrumented profiles and 24 ordinary controls.

The [receive](../receive-harness-0ffdc971/), [release](../release-harness-current-0ffdc971/)
and [TLS](../listener-tls-current-0ffdc971/) harnesses add 12, 8 and 20 executions.
Independent mapping and pair review remain open. No new pair has acceptance
credit and the release denominator remains unknown.
