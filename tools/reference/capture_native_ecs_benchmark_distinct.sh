#!/usr/bin/env bash
# S05-ECS-001: two native daemon benchmarking-source packet captures in isolated namespaces.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
python3 -B tools/reference/replay_native_ecs_benchmark_distinct.py --check-sources
source_commit=$(git rev-parse HEAD)

mkdir -p .reference/native-ecs-benchmark-distinct-runs
record=$(mktemp -d "$root/.reference/native-ecs-benchmark-distinct-runs/capture.XXXXXX")
target="$record/target"
binary="$target/debug/tdnsd"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
printf 'source_commit: %s\nCARGO_PROFILE_DEV_DEBUG=%s\nCARGO_INCREMENTAL=%s\n' \
    "$source_commit" "$CARGO_PROFILE_DEV_DEBUG" "$CARGO_INCREMENTAL" \
    >"$record/build-provenance.txt"
printf 'build: CARGO_TARGET_DIR=%s cargo +1.99.1 build --locked --offline -p tdnsd\n' \
    "$target" >>"$record/build-provenance.txt"
CARGO_TARGET_DIR="$target" cargo +1.99.1 build --locked --offline -p tdnsd \
    >"$record/build.log" 2>&1
test "$(git rev-parse HEAD)" = "$source_commit"
python3 -B tools/reference/replay_native_ecs_benchmark_distinct.py --check-sources \
    >"$record/source-check.txt"
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
printf 'daemon_sha256: %s\n' "$binary_sha" >>"$record/build-provenance.txt"

parent_netns=$(readlink /proc/self/ns/net)
first=$(TDNS_ECS_PARENT_NETNS="$parent_netns" timeout 30 unshare --user --map-root-user --net -- \
    sh -ec 'ip link set lo up; ip address add 198.18.0.31/32 dev lo; ip address add 198.18.0.32/32 dev lo; ip address add 198.19.0.33/32 dev lo; exec python3 -B tools/reference/replay_native_ecs_benchmark_distinct.py "$1"' sh "$binary")
printf '%s\n' "$first" >"$record/first.path"
test "$(git rev-parse HEAD)" = "$source_commit"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

second=$(TDNS_ECS_PARENT_NETNS="$parent_netns" timeout 30 unshare --user --map-root-user --net -- \
    sh -ec 'ip link set lo up; ip address add 198.18.0.31/32 dev lo; ip address add 198.18.0.32/32 dev lo; ip address add 198.19.0.33/32 dev lo; exec python3 -B tools/reference/replay_native_ecs_benchmark_distinct.py "$1"' sh "$binary")
printf '%s\n' "$second" >"$record/second.path"
test "$(git rev-parse HEAD)" = "$source_commit"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

python3 -B tools/reference/replay_native_ecs_benchmark_distinct.py --compare "$first" "$second" \
    >"$record/comparison.json"
cat "$record/comparison.json"
printf 'ignored run directory: %s\n' "$record"
