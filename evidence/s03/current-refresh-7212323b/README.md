# Transport replay after the UDP admission change

The [build](build.json) and [inventory](inventory.json.gz) at `7212323b`
contain [3,396 condition occurrences](summary.json) in 832 branch
functions over 2,569 spans. The 86 retained compiler inputs, ELF and LLVM
exports reconstructed exactly in the build checkout. Cargo dep-info uses
absolute paths. Reconstruct it there before moving the portable records.
The inventory rejected 15 mutations and the [mapping check](mapping-dispositions.json)
rejected 13. Six ambiguous mappings and 128 counterless functions remain open.

The [ordinary daemon](multi-interface-udp.json) returned all 16 replies on
two interfaces. Matched instrumented and ordinary runs reproduced
[10 admission](client-admission-cli.json), [12 listener](listener-socket.json)
and [36 HTTP](http-physical.json) profiles. The eleven candidate pairs
await independent review. The streamed HTTP upper branch remains open.

The [idle controls](quiescence-copies.json) distinguish explicit record
14462 from native record 19434 across 48 processes. Four [ECS profiles](ecs-maximum-copies.json)
exercised record 5014. Record 5717 was zero in those profiles only.

At `6952ac57` the same runtime supplied the [receive](../receive-harness-6952ac57/),
[release](../release-harness-current-6952ac57/) and [TLS](../listener-tls-current-6952ac57/)
harnesses with 12, 8 and 20 executions respectively. A cached TLS executable
failed the independent build check. The second successful run used a fresh
target directory. Both accepted input sets have distinct executables and
certificates. No pair or release denominator has been approved.
