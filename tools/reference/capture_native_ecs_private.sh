#!/usr/bin/env bash
# S05-ECS-001 native candidate: build and repeat in two fresh, loopback-only namespaces.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
python3 -B tools/reference/replay_native_ecs_private.py --check-sources

mkdir -p .reference/native-ecs-private-runs
record_dir=$(mktemp -d .reference/native-ecs-private-runs/capture.XXXXXX)
target_dir="$record_dir/target"
binary="$target_dir/debug/tdnsd"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
printf 'CARGO_PROFILE_DEV_DEBUG=%s\nCARGO_INCREMENTAL=%s\n' \
    "$CARGO_PROFILE_DEV_DEBUG" "$CARGO_INCREMENTAL" >"$record_dir/build-provenance.txt"
printf 'build: CARGO_TARGET_DIR=%s cargo +1.99.1 build --locked --offline -p tdnsd\n' "$target_dir" \
    >>"$record_dir/build-provenance.txt"
CARGO_TARGET_DIR="$target_dir" cargo +1.99.1 build --locked --offline -p tdnsd \
    >"$record_dir/build.log" 2>&1
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
printf 'daemon_sha256: %s\n' "$binary_sha" >>"$record_dir/build-provenance.txt"
parent_netns=$(readlink /proc/self/ns/net)

first=$(TDNS_ECS_PARENT_NETNS="$parent_netns" unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_ecs_private.py "$binary")
printf '%s\n' "$first" >"$record_dir/first.path"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

second=$(TDNS_ECS_PARENT_NETNS="$parent_netns" unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_ecs_private.py "$binary")
printf '%s\n' "$second" >"$record_dir/second.path"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

python3 -B tools/reference/replay_native_ecs_private.py --compare "$first" "$second" \
    >"$record_dir/comparison.json"
cat "$record_dir/comparison.json"
printf 'ignored run directory: %s\n' "$record_dir"
