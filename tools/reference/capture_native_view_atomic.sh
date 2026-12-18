#!/usr/bin/env bash
# S05-VIEW-001/002 native candidate, twice in independent loopback-only namespaces.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
source_commit=$(python3 -B tools/reference/replay_native_view_atomic.py --check-sources)

mkdir -p .reference/native-view-atomic-runs
record_dir=$(mktemp -d .reference/native-view-atomic-runs/capture.XXXXXX)
target_dir="$record_dir/target"
binary="$target_dir/debug/tdnsd"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
printf 'build: CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=%s cargo +1.99.1 build --locked --offline -p tdnsd\n' "$target_dir" \
    >"$record_dir/build-provenance.txt"
CARGO_TARGET_DIR="$target_dir" cargo +1.99.1 build --locked --offline -p tdnsd \
    >"$record_dir/build.log" 2>&1
test "$(git rev-parse HEAD)" = "$source_commit"
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
printf 'daemon_sha256: %s\n' "$binary_sha" >>"$record_dir/build-provenance.txt"
printf 'source_commit: %s\n' "$source_commit" >>"$record_dir/build-provenance.txt"
parent_netns=$(readlink /proc/self/ns/net)

first=$(TDNS_VIEW_PARENT_NETNS="$parent_netns" TDNS_VIEW_SOURCE_COMMIT="$source_commit" \
    unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_view_atomic.py "$binary")
printf '%s\n' "$first" >"$record_dir/first.path"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"
test "$(git rev-parse HEAD)" = "$source_commit"

second=$(TDNS_VIEW_PARENT_NETNS="$parent_netns" TDNS_VIEW_SOURCE_COMMIT="$source_commit" \
    unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_view_atomic.py "$binary")
printf '%s\n' "$second" >"$record_dir/second.path"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"
test "$(git rev-parse HEAD)" = "$source_commit"

python3 -B tools/reference/replay_native_view_atomic.py --compare "$first" "$second" \
    >"$record_dir/comparison.json"
cat "$record_dir/comparison.json"
printf 'ignored run directory: %s\n' "$record_dir"
