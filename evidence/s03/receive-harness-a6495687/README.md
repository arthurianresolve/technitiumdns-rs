# Current-source UDP receive harness at `a6495687`

Two independent optimized builds measured wildcard receive, concrete receive
and packet-truncation behavior against runtime source
`a6495687369a7cdc0669f13a57780d267bea6994`. Each build records six isolated
profiles; together, the runs contain twelve physical executions and two
candidate pairs. Both raw profile audits passed and rejected the seven wrong-binary, same-case,
reused-profile, wrong-occurrence, lost-outcome, failed-application and
merged-case controls.

The pairs remain candidates pending independent review. They grant no accepted
MC/DC credit and establish no daemon release denominator or percentage. The
reports are [build A](a.json) and [build B](b.json). Raw profiles and binaries
remain in the ignored local run directories
`.reference/s03-udp-receive.0ttqfykm` and
`.reference/s03-udp-receive.y3m3fiia`.

Reproduce with two fresh target directories:

```sh
python3 -B tools/decision-coverage/s03_udp_destination_single.py --target-dir /tmp/s03-a649-udp-A
python3 -B tools/decision-coverage/s03_udp_destination_single.py --target-dir /tmp/s03-a649-udp-B
.reference/verify-venv/bin/python -B tools/reference/verify_s03_receive_harness.py --audit .reference/s03-udp-receive.0ttqfykm .reference/s03-udp-receive.y3m3fiia
```
