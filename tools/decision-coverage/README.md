Run `bash tools/decision-coverage/probe.sh nightly-2026-11-09` with that nightly's
matching `llvm-tools` component installed. The optional GitHub workflow invokes
the same script by hand. The required MSRV workflow has no instrumentation.
The probe compiles separately into a new directory and collects one raw profile
per case. Check `checked.json` for the functional and branch-path results.
The hand-reviewed vectors in `cases.tsv` apply to this probe only.

Use these fields when recording project decisions:

| Record | Fields |
| --- | --- |
| Build | Candidate and source-map digests, executable digest, compiler and collector identity, target, features, optimization, test runner and rule version |
| Decision | Stable ID, revision, requirement ID, source range and symbol, ordered condition occurrences and polarity, short-circuit edges, support or exclusion reason |
| Evaluation | Build, decision and case IDs, distinct evaluation ID, passing required assertions, provenance for every condition occurrence and output, profile digest |
| Pair | Build and decision IDs, rule, target condition, two passing evaluations, fixed-input evidence for non-targets, verdict and rationale |
| Gap | Build and decision IDs, affected occurrences, unsupported or incomplete evidence, owner and retest trigger |

Store a skipped occurrence separately from an absent counter, missing mapping
or interrupted observer. An occurrence with neither true nor false branch
count is a valid skip in this probe only when the source map contains the
branch and the function was independently observed exactly once. Native MC/DC
records and condition pairing need separate validation before they can support
product coverage. The pattern example currently has no condition mapping.
