#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
source_commit=$(git rev-parse HEAD)
mkdir -p .reference/q046-candidate-runs
record=$(mktemp -d "$root/.reference/q046-candidate-runs/run.XXXXXX")
evidence_dir="$root/evidence/material-improvements"
printf 'Candidate Q046 resource capture directory: %s\n' "$record"

for capture in a b; do
    TDNS_Q046_CAPTURE_PATH="$record/candidate-$capture.json" \
        TDNS_Q046_SOURCE_COMMIT="$source_commit" \
        cargo +1.99.1 test --locked -p tdnsd --test q046_resource_comparison \
            q046_candidate_resource_fields_and_native_lifecycles_match_the_paired_schedule \
            -- --exact
done

python3 -B tools/reference/compare_q046_resource_reporting.py \
    "$record/candidate-a.json" "$record/candidate-b.json" \
    --original "$evidence_dir/original-resource-reporting/observations.json" \
    --original-comparison "$evidence_dir/original-resource-reporting/comparison.json" \
    --output-dir "$evidence_dir" --controls
