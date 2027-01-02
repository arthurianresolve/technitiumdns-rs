# Historical UDP receive harness at `035e6622`

This source-stale capture is preserved for audit history and is superseded by
the [current-source requalification at `a6495687`](../receive-harness-a6495687/README.md).

Both reports were captured from runtime source commit
`035e6622293c420fc050de33a775727ca0bf0ef8`. They cover wildcard and concrete
UDP receive behavior and packet truncation. Each build records six isolated
profiles; the two reports contain twelve physical executions and two candidate
pairs.

The audit replay passed for both runs. The observations receive no accepted
MC/DC credit, release denominator or percentage. Independent review remains
pending. The previous `63a2c9c9` reports are retained and checked as historical
evidence.

Raw profiles and binaries remain in the ignored local run directories
`.reference/s03-udp-receive.apz__kna` and
`.reference/s03-udp-receive.wleua658`. The committed reports are `a.json` and
`b.json`.

Capture and audit commands:

```sh
python3 -B tools/decision-coverage/s03_udp_destination_single.py --target-dir /tmp/s03-source-requalification-target
python3 -B tools/decision-coverage/s03_udp_destination_single.py --target-dir /tmp/s03-source-requalification-target
.reference/verify-venv/bin/python -B tools/reference/verify_s03_receive_harness.py --audit .reference/s03-udp-receive.apz__kna .reference/s03-udp-receive.wleua658
```
