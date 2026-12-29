# Transport replay after process descriptor reporting

The [build](build.json) and [inventory](inventory.json.gz) at `2cb17e64`
contain [3,398 condition occurrences](summary.json) in 833 branch
functions over 2,571 spans. The 86 retained compiler inputs, ELF and LLVM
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
14467 from native record 19439 across 48 processes. Four [ECS profiles](ecs-maximum-copies.json)
exercised record 5014. Record 5717 was zero in those profiles only.

The [receive](../receive-harness-2cb17e64/),
[release](../release-harness-current-2cb17e64/) and
[TLS](../listener-tls-current-2cb17e64/) harnesses ran twice each
on the same sources. They cover 12, 8 and 20 executions respectively.
The TLS trials used distinct executables and certificates. The portable
records replace the temporary manifest directory with `<private-harness>`
and preserve the manifest and build digests. No pair or
release denominator has been approved.
