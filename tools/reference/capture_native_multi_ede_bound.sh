#!/usr/bin/env bash
# S05-MULTI-EDE-BOUND: exact frozen TCP client and peer packets, two Rust processes.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
source_commit=$(python3 -B tools/reference/replay_native_multi_ede_bound.py --check-sources)

mkdir -p .reference/native-multi-ede-bound-runs
record=$(mktemp -d .reference/native-multi-ede-bound-runs/capture.XXXXXX)
build_dir="$record/target"
binary="$build_dir/debug/tdnsd"
printf 'build: CARGO_TARGET_DIR=%s CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 build --locked --offline -p tdnsd\n' "$build_dir" \
    > "$record/build-provenance.txt"
printf 'source_commit: %s\n' "$source_commit" >> "$record/build-provenance.txt"
CARGO_TARGET_DIR="$build_dir" CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 \
    cargo +1.99.1 build --locked --offline -p tdnsd > "$record/build.log" 2>&1
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
printf 'daemon_sha256: %s\n' "$binary_sha" >> "$record/build-provenance.txt"
parent_netns=$(readlink /proc/self/ns/net)

for capture in a b; do
  git fetch origin --quiet
  git merge-base --is-ancestor origin/dev HEAD
  test "$(git rev-parse HEAD)" = "$source_commit"
  report=$(TDNS_MULTI_EDE_SOURCE_COMMIT="$source_commit" \
      TDNS_MULTI_EDE_PARENT_NETNS="$parent_netns" \
      timeout 25 unshare --user --map-root-user --net -- \
      python3 -B tools/reference/replay_native_multi_ede_bound.py "$binary")
  printf '%s\n' "$report" > "$record/$capture.path"
  test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"
  test "$(git rev-parse HEAD)" = "$source_commit"
done

python3 -B tools/reference/replay_native_multi_ede_bound.py --compare \
    "$(cat "$record/a.path")" "$(cat "$record/b.path")" \
    > "$record/comparison.json"
cat "$record/comparison.json"
printf 'ignored run directory: %s\n' "$record"
