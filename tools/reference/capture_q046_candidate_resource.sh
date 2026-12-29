#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
source_commit=$(git rev-parse HEAD)
source_paths=(
    Cargo.toml Cargo.lock rust-toolchain.toml crates vendor
    tools/reference/capture_q046_candidate_resource.sh
    tools/reference/compare_q046_resource_reporting.py
    tools/reference/compare_original_resource_reporting.py
    tools/reference/verify_q046_current.py
    evidence/material-improvements/original-resource-input.json
)
check_source() {
    test "$(git rev-parse HEAD)" = "$source_commit"
    git ls-files --error-unmatch -- "${source_paths[@]}" >/dev/null
    test -z "$(git status --porcelain -- "${source_paths[@]}")" || {
        printf 'Commit the Q046 inputs before collecting evidence.\n' >&2
        exit 2
    }
}
check_source
export TDNS_Q046_RUSTC TDNS_Q046_TARGET
TDNS_Q046_RUSTC=$(rustc +1.99.1 -vV | awk '/^release:/ {print $2}')
TDNS_Q046_TARGET=$(rustc +1.99.1 -vV | awk '/^host:/ {print $2}')
test "$TDNS_Q046_RUSTC" = 1.99.1
test -n "$TDNS_Q046_TARGET"
mkdir -p .reference/q046-candidate-runs
record=$(mktemp -d "$root/.reference/q046-candidate-runs/run.XXXXXX")
evidence_dir="$root/evidence/material-improvements"
printf 'Candidate Q046 resource capture directory: %s\n' "$record"

for capture in a b; do
    TDNS_Q046_CAPTURE_PATH="$record/candidate-$capture.json" \
        TDNS_Q046_SOURCE_COMMIT="$source_commit" \
        unshare --user --map-root-user --net -- sh -ec '
            ip link set lo up
            exec "$@"
        ' q046-capture env TDNS_Q046_INCLUDE_ITERATIVE=1 cargo +1.99.1 test --locked -p tdnsd --test q046_resource_comparison \
            q046_candidate_resource_fields_and_native_lifecycles_match_the_paired_schedule \
            -- --exact
    check_source
    test -s "$record/candidate-$capture.json"
done

python3 -B tools/reference/compare_q046_resource_reporting.py \
    "$record/candidate-a.json" "$record/candidate-b.json" \
    --original "$evidence_dir/original-resource-reporting/observations.json" \
    --original-comparison "$evidence_dir/original-resource-reporting/comparison.json" \
    --output-dir "$evidence_dir" --controls
