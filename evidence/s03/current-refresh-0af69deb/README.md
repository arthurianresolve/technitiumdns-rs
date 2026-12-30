# S03 Q045 current-source UDP destination evidence

This evidence is bound to source commit `0af69debcbb78ac4adff14f9b963bcb38573bd2d`.
The compressed [current-source inventory](inventory.json.gz) has 4,028 LLVM
file records: 3,694 function branch occurrences, 334 named folds, and no
unexplained residuals. It still has 127 functions without linked counters;
those remain unmeasured. The inventory validator reconciled these records and
rejected all 15 negative controls.

The [source-attributed release report](../s03-q045-current-source.json)
reconstructs two Q045 candidate pairs from four retained `tdnsd` profiles:

| Decision | Candidate evidence | Review status |
| --- | --- | --- |
| D01 · `Destination::new` | Wildcard and concrete listener outcomes, repeated twice per daemon. The source flow attributes the two evaluations to `bind_dns` and `serve_datagrams` on the same UDP socket. | Independent review pending |
| D03 · `Destination::send` | Wildcard and concrete listener outcomes, evaluated once per daemon. | Independent review pending |

The build is a default-feature, optimized Linux x86_64 `tdnsd` with LLVM
condition instrumentation. The report retains the build, source, binary,
profile, export, collector and parent-report digests. The v2 companion replayed
the four profiles from the v1 run and added the source-flow attribution; it did
not claim a second daemon capture.

These are two candidate pairs. Independently accepted pairs remain zero, and
the release denominator and percentage remain unset. The inventory and these
two pairs do not close Q045 or the daemon-wide S03 coverage obligation.

The private build, raw profiles and process logs remain under the ignored
`.reference/s03-current-coverage-0af69deb` directory. Replay the source-attributed
report with:

```sh
python3 tools/decision-coverage/s03_daemon_udp_destination_current.py \
  --binary .reference/s03-current-coverage-0af69deb/target/release/tdnsd \
  --build .reference/s03-current-coverage-0af69deb/build.json \
  --work .reference/s03-current-coverage-0af69deb/udp-destination-final \
  --output evidence/s03/s03-q045-current-source.json \
  --replay
python3 tools/decision-coverage/test_s03_daemon_udp_destination_current.py
```
