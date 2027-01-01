# Archived integrated Q046 profile at `0b2292b4`

The former current report is preserved in

[`q046-native-quiescence-integrated-0b2292b4.json`](q046-native-quiescence-integrated-0b2292b4.json)

with SHA-256 `33cdf07b4e2cd81bb7616a27d2e5370a7cf97998038ebaa64a86f40f9e185c60`.
It maps five isolated owner and shutdown profiles to one compiled
`NativeSocketSnapshot::quiescent` occurrence. Three candidate pairs observe
each owner predicate both ways while holding the other owner fields constant.
LLVM emitted no MC/DC records, so the pairs remained unreviewed without
coverage credit.

Capture and raw-profile replay passed with seven rejected negative controls.
This report predates the final verifier-audit fixes that bind the mapper digest
to the capture commit and compare the recorded compiled-function count during
replay. Its former snapshot confirmation at `e525d833` is historical and does
not qualify those later verifier inputs.
