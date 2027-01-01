# Archived integrated Q046 profile at `097914ab`

The former current report is preserved in

[`q046-native-quiescence-integrated-097914ab.json`](q046-native-quiescence-integrated-097914ab.json)

with SHA-256 `ca4409dd31ded6a09aa2c4dfb379d2447b903941d6a3240676f9b43c2989a4d3`.
It maps five isolated owner and shutdown profiles to one compiled
`NativeSocketSnapshot::quiescent` occurrence. Three candidate pairs observe
each owner predicate both ways while holding the other owner fields constant.
LLVM emitted no MC/DC records; the candidates remained unreviewed without
coverage credit.

Capture and raw-profile replay passed with seven rejected negative controls.
The clean snapshot replay at `462cbe79` matched the export but the source
mapper still expected replay-root filenames. That failure is preserved in
[`replay-q046-native-snapshot-462cbe79.json`](replay-q046-native-snapshot-462cbe79.json).
The ignored binary and profiles were replaced by the later capture, so this
archive has no current raw-profile replay claim.
