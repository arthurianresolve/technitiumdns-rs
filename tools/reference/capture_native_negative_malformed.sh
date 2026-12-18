#!/usr/bin/env bash
# S05-NEG-ADMISSION: two isolated Rust daemon processes, original client/peer wire.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
source_commit=$(python3 -B tools/reference/replay_native_negative_malformed.py --check-sources)

mkdir -p .reference/native-negative-malformed-runs
record=$(mktemp -d .reference/native-negative-malformed-runs/capture.XXXXXX)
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

first=$(TDNS_NATIVE_NEG_SOURCE_COMMIT="$source_commit" TDNS_NATIVE_NEG_PARENT_NETNS="$parent_netns" \
    timeout 45 unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_negative_malformed.py "$binary")
printf '%s\n' "$first" > "$record/first.path"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

second=$(TDNS_NATIVE_NEG_SOURCE_COMMIT="$source_commit" TDNS_NATIVE_NEG_PARENT_NETNS="$parent_netns" \
    timeout 45 unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_negative_malformed.py "$binary")
printf '%s\n' "$second" > "$record/second.path"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

python3 -B tools/reference/replay_native_negative_malformed.py --compare "$first" "$second" \
    > "$record/comparison.json"
cat "$record/comparison.json"
printf 'ignored run directory: %s\n' "$record"
