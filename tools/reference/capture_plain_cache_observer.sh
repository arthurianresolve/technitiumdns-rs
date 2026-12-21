#!/usr/bin/env bash
# S05-FAILURE-001: inspect a disposable daemon build after the late plain retry.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin dev --quiet
git merge-base --is-ancestor origin/dev HEAD
git diff --quiet HEAD -- crates Cargo.toml Cargo.lock rust-toolchain.toml
test -z "$(git ls-files --others --exclude-standard -- crates)"
source_commit=$(git rev-parse HEAD)

mkdir -p .reference/plain-cache-race-runs
record=$(mktemp -d "$PWD/.reference/plain-cache-race-runs/capture.XXXXXX")
source="$record/source"
git worktree add --detach "$source" "$source_commit" > "$record/worktree.log" 2>&1
trap 'git worktree remove --force "$source"' EXIT

(
    cd "$source"
    python3 -B tools/reference/observe_plain_cache.py --instrument
)
export CARGO_TARGET_DIR="$record/target" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
(
    cd "$source"
    cargo +1.99.1 test -p tdnsd --test resolver_failure --locked --offline \
        --no-run --message-format=json > "$record/build.jsonl" 2> "$record/build.stderr"
)
python3 - "$record" <<'PY'
import json
from pathlib import Path
import sys

record = Path(sys.argv[1])
artifacts = [json.loads(line) for line in (record / 'build.jsonl').read_text().splitlines()]
binaries = [row['executable'] for row in artifacts
            if row.get('reason') == 'compiler-artifact'
            and row['target']['name'] == 'resolver_failure' and row.get('executable')]
if len(binaries) != 1:
    raise SystemExit('resolver failure test binary identity differs')
(record / 'test-binary.path').write_text(binaries[0] + '\n')
PY

binary=$(cat "$record/test-binary.path")
test_name=s05_failure_001_late_plain_reply_keeps_complete_cache_entry
parent_netns=$(readlink /proc/self/ns/net)
for run in first second; do
    TDNS_OBSERVER_PARENT_NS="$parent_netns" timeout 25 \
        unshare --user --map-root-user --net -- sh -ec '
            ip link set lo up
            test "$(readlink /proc/self/ns/net)" != "$TDNS_OBSERVER_PARENT_NS"
            exec "$@"
        ' observer "$binary" --exact "$test_name" --nocapture \
        > "$record/$run.log" 2>&1
done

test "$(git rev-parse HEAD)" = "$source_commit"
python3 -B tools/reference/observe_plain_cache.py --report "$record"
printf 'ignored run directory: %s\n' "$record"
