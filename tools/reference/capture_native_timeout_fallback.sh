#!/usr/bin/env bash
# S05-FAILURE-001: frozen original input, two independent loopback-only Rust replays.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
check_runtime_source() {
    git diff --quiet HEAD -- crates Cargo.toml Cargo.lock
    test -z "$(git ls-files --others --exclude-standard -- crates)"
}
check_runtime_source
source_commit=$(python3 -B tools/reference/replay_native_timeout_fallback.py --check-sources)
crates_tree=$(git rev-parse HEAD:crates)

mkdir -p .reference/native-timeout-fallback-runs
record=$(mktemp -d .reference/native-timeout-fallback-runs/capture.XXXXXX)
binary="$record/tdnsd-pinned"
printf 'build: cargo +1.99.1 build --locked --offline -p tdnsd\n' \
    > "$record/build-provenance.txt"
printf 'source_commit: %s\n' "$source_commit" >> "$record/build-provenance.txt"
printf 'crates_tree: %s\n' "$crates_tree" >> "$record/build-provenance.txt"
cargo +1.99.1 build --locked --offline -p tdnsd > "$record/build.log" 2>&1
check_runtime_source
cp target/debug/tdnsd "$binary"
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
printf 'daemon_sha256: %s\n' "$binary_sha" >> "$record/build-provenance.txt"
parent_netns=$(readlink /proc/self/ns/net)

first=$(TDNS_TIMEOUT_FALLBACK_SOURCE_COMMIT="$source_commit" \
    TDNS_TIMEOUT_FALLBACK_PARENT_NETNS="$parent_netns" \
    timeout 90 unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_timeout_fallback.py "$binary")
printf '%s\n' "$first" > "$record/first.path"
test "$(git rev-parse HEAD)" = "$source_commit"
test "$(git rev-parse HEAD:crates)" = "$crates_tree"
check_runtime_source
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

second=$(TDNS_TIMEOUT_FALLBACK_SOURCE_COMMIT="$source_commit" \
    TDNS_TIMEOUT_FALLBACK_PARENT_NETNS="$parent_netns" \
    timeout 90 unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_timeout_fallback.py "$binary")
printf '%s\n' "$second" > "$record/second.path"
test "$(git rev-parse HEAD)" = "$source_commit"
test "$(git rev-parse HEAD:crates)" = "$crates_tree"
check_runtime_source
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

python3 -B tools/reference/replay_native_timeout_fallback.py --compare "$first" "$second" \
    > "$record/comparison.json"
cat "$record/comparison.json"
printf 'ignored run directory: %s\n' "$record"
