#!/usr/bin/env bash
# S05-FORWARD-002 Rust daemon: repeat the pinned incomplete-TC fixture in two fresh namespaces.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
python3 -B tools/reference/replay_native_tc_incomplete.py --check-sources
source_commit=$(git rev-parse HEAD)

mkdir -p .reference/native-tc-incomplete-runs
record=$(mktemp -d .reference/native-tc-incomplete-runs/capture.XXXXXX)
printf 'build: cargo +1.99.1 build --locked --offline -p tdnsd\n' > "$record/build-provenance.txt"
cargo +1.99.1 build --locked --offline -p tdnsd > "$record/build.log" 2>&1
test "$(git rev-parse HEAD)" = "$source_commit"
binary_sha=$(sha256sum target/debug/tdnsd | cut -d' ' -f1)
printf 'daemon_sha256: %s\n' "$binary_sha" >> "$record/build-provenance.txt"
parent_netns=$(readlink /proc/self/ns/net)

first=$(TDNS_TC_PARENT_NETNS="$parent_netns" timeout 30 unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_tc_incomplete.py target/debug/tdnsd)
printf '%s\n' "$first" > "$record/first.path"
test "$(sha256sum target/debug/tdnsd | cut -d' ' -f1)" = "$binary_sha"
test "$(git rev-parse HEAD)" = "$source_commit"

second=$(TDNS_TC_PARENT_NETNS="$parent_netns" timeout 30 unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_tc_incomplete.py target/debug/tdnsd)
printf '%s\n' "$second" > "$record/second.path"
test "$(sha256sum target/debug/tdnsd | cut -d' ' -f1)" = "$binary_sha"
test "$(git rev-parse HEAD)" = "$source_commit"

python3 -B tools/reference/replay_native_tc_incomplete.py --compare "$first" "$second" \
    > "$record/comparison.json"
cat "$record/comparison.json"
printf 'ignored run directory: %s\n' "$record"
