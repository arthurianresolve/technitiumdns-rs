# Archived integrated Q046 profile at `3274589a`

The former current report is preserved in

[`q046-native-quiescence-integrated-3274589a.json`](q046-native-quiescence-integrated-3274589a.json)

with SHA-256 `9828001b796df5417f78f71c1f119cf87739a067fbe302e43a58e1e690686f62`.
It maps five isolated owner and shutdown profiles to one compiled
`NativeSocketSnapshot::quiescent` occurrence. Three candidate pairs observe
each owner predicate both ways while holding the other owner fields constant.
LLVM emitted no MC/DC records; the pairs were pending independent review and
received no coverage credit.

Its capture-time raw-profile replay passed and rejected six negative
controls. The first clean snapshot replay at `406853dd` failed because the
LLVM source filter used the replay worktree path while the binary recorded
the capture worktree path. The failure is preserved in
[`replay-q046-native-snapshot-406853dd.json`](replay-q046-native-snapshot-406853dd.json).
The ignored binary and profiles were replaced by the later schema-v2 capture,
so this archive has no current raw-profile replay claim.
