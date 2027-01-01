# Integrated Q046 profile at `7d43758b`

The current integrated profile is
[`q046-native-quiescence-integrated.json`](q046-native-quiescence-integrated.json),
captured from source `7d43758b1e993ca620f506c7bfa3130597156b5a`. It maps five
isolated owner/shutdown profiles to one compiled
`NativeSocketSnapshot::quiescent` occurrence. It binds the integrated capture
tool and native condition mapper digests, the release binary, toolchain,
instrumentation flags and profile files.

`q046_integrated_condition_capture.py --replay` passed and rejected six
tampered-record controls. The campaign runner's first clean-snapshot replay is
still pending; it must materialize the ignored binary and profiles by digest.
LLVM emitted no MC/DC records. The three pairs remain unreviewed candidates
without coverage credit, and the complete S01 denominator remains open.
