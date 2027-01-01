#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
source_commit=$(git rev-parse HEAD)
check_source() {
    python3 -B tools/reference/q046_source_scope.py \
        --source-commit "$source_commit" --expected-head "$source_commit"
}
check_source
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
export TDNS_Q046_RUSTC TDNS_Q046_TARGET
TDNS_Q046_RUSTC=$(rustc +1.99.1 -vV | awk '/^release:/ {print $2}')
TDNS_Q046_TARGET=$(rustc +1.99.1 -vV | awk '/^host:/ {print $2}')
test "$TDNS_Q046_RUSTC" = 1.99.1
test -n "$TDNS_Q046_TARGET"
mkdir -p .reference/q046-candidate-runs
record=$(mktemp -d "$root/.reference/q046-candidate-runs/run.XXXXXX")
evidence_dir="$root/evidence/material-improvements"
printf 'Candidate Q046 resource capture directory: %s\n' "$record"

namespace_holder_files=()
cleanup_namespace_holders() {
    local holder_file holder_pid
    for holder_file in "${namespace_holder_files[@]}"; do
        if [[ -r "$holder_file" ]]; then
            read -r holder_pid < "$holder_file" || continue
            if [[ "$holder_pid" =~ ^[0-9]+$ ]]; then
                kill "$holder_pid" 2>/dev/null || true
            fi
            rm -f -- "$holder_file"
        fi
    done
}
trap cleanup_namespace_holders EXIT

for capture in a b; do
    holder_file="$record/netns-holder-$capture.pid"
    namespace_holder_files+=("$holder_file")
    TDNS_Q046_CAPTURE_PATH="$record/candidate-$capture.json" \
        TDNS_Q046_SOURCE_COMMIT="$source_commit" \
        TDNS_Q046_NAMESPACE_HOLDER_PATH="$holder_file" \
        unshare --user --map-root-user --net -- sh -ec '
            ip link set lo up
            sleep 300 &
            printf "%s\n" "$!" > "$TDNS_Q046_NAMESPACE_HOLDER_PATH"
            exec "$@"
        ' q046-capture env TDNS_Q046_INCLUDE_ITERATIVE=1 cargo +1.99.1 test --locked --offline -p tdnsd --test q046_resource_comparison \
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

repeat_dir="$evidence_dir/original-resource-reporting/q046-repeat-20270101"
repeat_output="$record/supplemental-repeat"
python3 -B tools/reference/compare_q046_resource_reporting.py \
    "$record/candidate-a.json" "$record/candidate-b.json" \
    --original "$repeat_dir/observations.json" \
    --original-comparison "$repeat_dir/comparison.json" \
    --output-dir "$repeat_output" --controls
cp "$repeat_output/candidate-resource-comparison.json" \
    "$repeat_dir/candidate-resource-comparison.json"
