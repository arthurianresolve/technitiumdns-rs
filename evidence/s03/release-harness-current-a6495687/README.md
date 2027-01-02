# Current-source release harness at `a6495687`

Two independently built optimized harnesses measured four egress and TLS
policy condition pairs against runtime source
`a6495687369a7cdc0669f13a57780d267bea6994`. Together, the two runs produced
eight physical executions with distinct binary, certificate and profile
identities. Both audits reproduced all observations and rejected the seven wrong-binary,
same-case, reused-profile, wrong-occurrence, lost-outcome, failed-application
and merged-case controls.

The four pairs remain candidates pending independent review. This separate
release-profile harness does not establish `tdnsd` release coverage, a release
denominator or a coverage percentage. It grants no accepted MC/DC credit.

The reports are [build A](a.json) and [build B](b.json). Raw profiles,
certificates and binaries remain in the ignored local run directories
`.reference/s03-release-cases.fdyhg4me` and
`.reference/s03-release-cases.wahxmc7u`.

Reproduce with two fresh target directories:

```sh
python3 -B tools/decision-coverage/s03_release_cases.py --target-dir /tmp/s03-a649-release-A
python3 -B tools/decision-coverage/s03_release_cases.py --target-dir /tmp/s03-a649-release-B
.reference/verify-venv/bin/python -B tools/reference/verify_s03_release_harness.py --audit .reference/s03-release-cases.fdyhg4me .reference/s03-release-cases.wahxmc7u
```
