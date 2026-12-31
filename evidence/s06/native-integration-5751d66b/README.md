# Native routing and referral current-source requalification

At `5751d66b`, the frozen native routing and referral schedules were rerun
against the current daemon. The report retains the two runs for each schedule,
unchanged-driver controls, source and runtime pins, response comparisons,
process identities, and raw capture digests. The raw captures were audited
before the report was pinned.

Run `python3 -B tools/reference/native_integration_evidence.py` to verify the
source-bound report and historical archive. This evidence remains pending
independent review and does not establish MC/DC completion or slice acceptance.
