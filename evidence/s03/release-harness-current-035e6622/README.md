# Historical release harness at `035e6622`

This source-stale capture is preserved for audit history and is superseded by
the [current-source requalification at `a6495687`](../release-harness-current-a6495687/README.md).

Both reports were captured from runtime source commit
`035e6622293c420fc050de33a775727ca0bf0ef8`. They cover the separate release
harness for outbound deadline and TLS policy conditions. Each independently
built harness produced four candidate pairs; the two reports contain eight
executions and distinct binary, certificate and profile identities.

The audit replay passed for both runs and rejected all seven negative controls.
This harness is not `tdnsd` release coverage. It contributes no accepted MC/DC
pairs, release denominator or percentage. Independent review remains pending.
The previous `63a2c9c9` reports are retained and checked as historical evidence.

Raw profiles and binaries remain in the ignored local run directories
`.reference/s03-release-cases.yx9h6782` and
`.reference/s03-release-cases.wid5x4et`. The committed reports are `a.json` and
`b.json`.

Capture and audit commands:

```sh
python3 -B tools/decision-coverage/s03_release_cases.py --target-dir /tmp/s03-source-requalification-target
python3 -B tools/decision-coverage/s03_release_cases.py --target-dir /tmp/s03-source-requalification-target
.reference/verify-venv/bin/python -B tools/reference/verify_s03_release_harness.py --audit .reference/s03-release-cases.yx9h6782 .reference/s03-release-cases.wid5x4et
```
