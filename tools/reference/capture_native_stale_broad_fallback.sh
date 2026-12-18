#!/usr/bin/env bash
# S05-STALE-SCOPE-BROAD: fresh Rust binary, two loopback-only daemon processes.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
source_commit=$(python3 -B tools/reference/replay_native_stale_broad_fallback.py --check-sources)

mkdir -p .reference/native-stale-broad-fallback-runs
record=$(mktemp -d .reference/native-stale-broad-fallback-runs/capture.XXXXXX)
target="$record/target"
binary="$target/debug/tdnsd"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
printf 'source_commit: %s\nbuild: CARGO_TARGET_DIR=%s CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 build --locked --offline -p tdnsd\n' \
  "$source_commit" "$target" >"$record/build-provenance.txt"
CARGO_TARGET_DIR="$target" cargo +1.99.1 build --locked --offline -p tdnsd \
  >"$record/build.log" 2>&1
test "$(git rev-parse HEAD)" = "$source_commit"
python3 -B tools/reference/replay_native_stale_broad_fallback.py --check-sources \
  >"$record/source-check.txt"
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
printf 'daemon_sha256: %s\n' "$binary_sha" >>"$record/build-provenance.txt"
parent_netns=$(readlink /proc/self/ns/net)

first=$(TDNS_BROAD_SOURCE_COMMIT="$source_commit" TDNS_BROAD_PARENT_NETNS="$parent_netns" \
  timeout 40 unshare --user --map-root-user --net -- \
  python3 -B tools/reference/replay_native_stale_broad_fallback.py "$binary")
printf '%s\n' "$first" >"$record/first.path"
test "$(git rev-parse HEAD)" = "$source_commit"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

second=$(TDNS_BROAD_SOURCE_COMMIT="$source_commit" TDNS_BROAD_PARENT_NETNS="$parent_netns" \
  timeout 40 unshare --user --map-root-user --net -- \
  python3 -B tools/reference/replay_native_stale_broad_fallback.py "$binary")
printf '%s\n' "$second" >"$record/second.path"
test "$(git rev-parse HEAD)" = "$source_commit"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

python3 -B tools/reference/replay_native_stale_broad_fallback.py --compare "$first" "$second" \
  >"$record/comparison.json"
cat "$record/comparison.json"
printf 'ignored run directory: %s\n' "$record"
