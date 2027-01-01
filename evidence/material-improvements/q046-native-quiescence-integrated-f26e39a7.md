# Archived integrated Q046 profile at `f26e39a7`

The former current report is preserved in

[`q046-native-quiescence-integrated-f26e39a7.json`](q046-native-quiescence-integrated-f26e39a7.json)

with SHA-256 `4449ead4d24960a485d8ad6ecc8f2e95ae7ab6a591f182071b78c2dbf1e1f0c0`.
It maps five isolated owner and shutdown profiles to one compiled
`NativeSocketSnapshot::quiescent` occurrence. Three candidate pairs observe
each owner predicate both ways while holding the other owner fields constant.
LLVM emitted no MC/DC records, so the pairs remained unreviewed and received
no coverage credit.

Capture and raw-profile replay passed with seven rejected negative controls.
The clean snapshot replay at `912ee5c3` selected the same two source files but
the export hash still contained the capture root. Its failure is preserved in
[`replay-q046-native-snapshot-912ee5c3.json`](replay-q046-native-snapshot-912ee5c3.json).
The ignored binary and profiles were replaced by the later capture, so this
archive has no current raw-profile replay claim.
