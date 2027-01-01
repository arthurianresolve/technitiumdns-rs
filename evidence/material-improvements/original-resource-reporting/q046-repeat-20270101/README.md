# Supplemental Q046 original resource repeat

Two fresh pinned-original processes ran on 2027-01-01 in separate loopback-only
network namespaces, each pinned to one CPU. They used the pinned DNS server
`9c16176002f17d88a255180d2668169411dc39e7`, TechnitiumLibrary
`e977ca5c56e0eda080b17fcd6eb4291c108be7db`, .NET SDK 10.0.405, and the same
synthetic `S01-RESOURCE-001` input. The observer source and input digests are
bound in [observations.json](observations.json).

The original-only verifier matched both captures within the declared RSS,
descriptor, and subnet-sampling bounds. It checked nine assertion groups across
28 sample phases and rejected 14 negative controls. The raw reference logs,
runner binaries, certificates, and temporary keys remain outside Git.

The [supplemental candidate comparison](candidate-resource-comparison.json)
replays the existing two Rust captures against this fresh original pair. It
matched all 13 original field mappings and retains 26 Rust-only mappings. The
candidate captures remain bound to source `044c1f6a`; the fresh original
observations were captured at `219313987868119a2a1ddae6e630e54dec25df67`.
The current Q046 source-scope check confirms the candidate's runtime and
observer inputs remain equivalent at the current source. No candidate daemon
was recaptured for this supplemental comparison.

The existing selected Q046 comparison remains unchanged because it is bound to
the original observations in the parent directory. This repeat is additional
original evidence; it does not replace that baseline. Independent review,
unmeasured resource owners, structural coverage, and S01 acceptance remain
open.

The original-only comparison was produced from the private run printed by
`capture_original_resource_reporting.sh`. Raw reference logs and the runner
remain under the ignored `.reference/` directory and are not part of this
committed bundle. In the capture workspace, rerun the original-only checks
against that run directory (the generated directory name is local and varies):

```sh
RUN_DIR=.reference/original-resource-reporting-runs/run.LOCAL_ID
python3 -B tools/reference/compare_original_resource_reporting.py \
  "$RUN_DIR" \
  --inputs evidence/material-improvements/original-resource-input.json --controls
```

This command rechecks the private raw records and regenerates their normalized
comparison. A clean checkout can verify the committed observations and replay
the Rust pair with the command below; it cannot revalidate the omitted raw
records independently.

Replay the paired candidate comparison:

```sh
python3 -B tools/reference/compare_q046_resource_reporting.py \
  evidence/material-improvements/candidate-resource-report-a.json \
  evidence/material-improvements/candidate-resource-report-b.json \
  --original evidence/material-improvements/original-resource-reporting/q046-repeat-20270101/observations.json \
  --original-comparison evidence/material-improvements/original-resource-reporting/q046-repeat-20270101/comparison.json \
  --output-dir .reference/q046-repeat-replay --controls
```

The replay reports 13 matched original fields, 26 candidate-only mappings,
67 rejected candidate controls, 14 rejected original controls, and pending
independent review.
