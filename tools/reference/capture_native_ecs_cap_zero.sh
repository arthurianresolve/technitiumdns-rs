#!/usr/bin/env bash
# S05-ECS-001: paired native-daemon replay for an ECS source cap of /0.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
python3 -B tools/reference/replay_native_ecs_cap_zero.py --check-sources
source_commit=$(git rev-parse HEAD)

mkdir -p .reference/native-ecs-cap-zero-runs
record=$(mktemp -d "$root/.reference/native-ecs-cap-zero-runs/capture.XXXXXX")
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
python3 -B tools/reference/replay_native_ecs_cap_zero.py --check-sources \
    >"$record/source-check.txt"
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
printf 'daemon_sha256: %s\n' "$binary_sha" >>"$record/build-provenance.txt"

parent_netns=$(readlink /proc/self/ns/net)
first=$(TDNS_ECS_PARENT_NETNS="$parent_netns" timeout 30 unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_ecs_cap_zero.py "$binary")
test "$(git rev-parse HEAD)" = "$source_commit"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"
cp "$first" evidence/s05/resolver-ecs-cap-zero-native-candidate-a.json

second=$(TDNS_ECS_PARENT_NETNS="$parent_netns" timeout 30 unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_ecs_cap_zero.py "$binary")
test "$(git rev-parse HEAD)" = "$source_commit"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"
cp "$second" evidence/s05/resolver-ecs-cap-zero-native-candidate-b.json

python3 -B tools/reference/replay_native_ecs_cap_zero.py --compare \
    evidence/s05/resolver-ecs-cap-zero-native-candidate-a.json \
    evidence/s05/resolver-ecs-cap-zero-native-candidate-b.json \
    >evidence/s05/resolver-ecs-cap-zero-native-candidate-pair.json
cat evidence/s05/resolver-ecs-cap-zero-native-candidate-pair.json
printf 'ignored run directory: %s\n' "$record"
