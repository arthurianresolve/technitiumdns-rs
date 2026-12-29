# Held periodic-edit observer controls — no hourly credit

At producer `23cf44dbb7ccd10f9e5a229abd04176d043955c4`, all five Q047 edit
schedules ran twice through the new periodic-edit collector with the explicit
`manual-control` trigger. Twenty fresh original processes include warm restart.
The retained FeedPeriodic host was actually built at `24721e78`; its source is
unchanged and its executable remains `6f22680d…51424789`. Original assemblies,
runtime and culture are pinned. A substituted Core assembly was rejected before
startup with empty stdout. No original clock or timer was modified.

The [manifest](manifest.json) binds the producer, host build, executable hashes,
25 transitive capture/model inputs, execution commands, independent comparisons,
log digests, frozen observations and substitution control. Only normalized
synthetic observations are published. Raw credentials/state, binaries and logs
remain private.

All ten observations pass the [precommitted expectation model](../../../tools/reference/compare_feed_periodic_edits.py):
**136 readbacks and 100 HTTP requests**. The independent canary stays enabled
while a held OLD-validator response spans parser, parser ABA, disable, enable
ABA or identical settings. Edit-triggered CURRENT responses finish first; the
original subsequently admits the late OBSOLETE file/rules according to its
current role. A final CURRENT update and manual 304 verify cache/validator
recovery through fresh processes. The intended Rust generation rejection is
not substituted for that measured original behavior.

The [common-original comparison](comparison.json) removes only the additional
held-response snapshot. The remaining **126 readbacks** match the earlier
`915023c8` automatic-overlap corpus on command, role, allowed state, exact cache
and controls. Blocked state retains the prior two-state bound during asynchronous
disable reload. All per-source HTTP validator sequences match. Sources may
interleave differently; no total-order equivalence is inferred.

These runs qualify the observer, with the new host's unchanged one-hour setting.
They explicitly call force refresh to obtain the held request and receive
**no periodic/hourly credit**. Ten separate real periodic trials were started
from the same frozen producer after these controls passed. Their results are
not included here and remain unqualified until terminal execution and comparison.
The collector retains normalized incomplete checkpoints if a long trial fails.

Twenty-two tests challenge manual/hourly relabeling, incomplete checkpoints,
initial timer identity and timing, isolation, fresh processes, pinned assemblies,
early or late publication, canary enablement, cache/validator changes, clock
mutation, restart counting and no-op HTTP work. Existing manual/automatic
observations remain frozen. No reviewer has expanded the historical manual-URL
approval. Rust queued-refresh checks, current whole-slice integration, S09
transactions, structural coverage, independent disposition and S04 acceptance
remain separate.

```sh
python3 -B tools/reference/verify_feed_periodic_edits.py --trigger manual-control
python3 -B -m unittest discover -s tools/reference -p test_compare_feed_periodic_edits.py
```
