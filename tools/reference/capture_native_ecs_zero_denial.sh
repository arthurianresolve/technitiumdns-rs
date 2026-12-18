#!/usr/bin/env bash
# S05-STALE-ZERO-DENIAL: source-bound Rust daemon replay in two fresh namespaces.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
python3 -B tools/reference/replay_native_ecs_zero_denial.py --check-fixture
source_commit=$(python3 -B tools/reference/replay_native_ecs_zero_denial.py --check-sources)

mkdir -p .reference/native-ecs-zero-denial-runs
record=$(mktemp -d .reference/native-ecs-zero-denial-runs/capture.XXXXXX)
build_dir="$record/target"
binary="$build_dir/debug/tdnsd"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
printf 'source_commit: %s\nbuild: CARGO_TARGET_DIR=%s CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 build --locked --offline -p tdnsd\n' \
  "$source_commit" "$build_dir" > "$record/build-provenance.txt"
CARGO_TARGET_DIR="$build_dir" cargo +1.99.1 build --locked --offline -p tdnsd \
  > "$record/build.log" 2>&1
test "$(git rev-parse HEAD)" = "$source_commit"
python3 -B tools/reference/replay_native_ecs_zero_denial.py --check-sources \
  > "$record/source-check.txt"
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
printf 'daemon_sha256: %s\n' "$binary_sha" >> "$record/build-provenance.txt"
parent_netns=$(readlink /proc/self/ns/net)

first=$(TDNS_ZERO_DENIAL_PARENT_NETNS="$parent_netns" \
  timeout 50 unshare --user --map-root-user --net -- \
  python3 -B tools/reference/replay_native_ecs_zero_denial.py "$binary" \
  2> "$record/first.stderr")
printf '%s\n' "$first" > "$record/first.path"
test "$(git rev-parse HEAD)" = "$source_commit"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

second=$(TDNS_ZERO_DENIAL_PARENT_NETNS="$parent_netns" \
  timeout 50 unshare --user --map-root-user --net -- \
  python3 -B tools/reference/replay_native_ecs_zero_denial.py "$binary" \
  2> "$record/second.stderr")
printf '%s\n' "$second" > "$record/second.path"
test "$(git rev-parse HEAD)" = "$source_commit"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

python3 -B tools/reference/replay_native_ecs_zero_denial.py --compare "$first" "$second" \
  > "$record/comparison.json"
cat "$record/comparison.json"
printf 'ignored run directory: %s\n' "$record"
