#!/usr/bin/env bash
# S05-ECS-001 native candidate: repeat CNAME terminal denials in two fresh namespaces.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
python3 -B tools/reference/replay_native_cname_negative.py --check-sources
source_commit=$(git rev-parse HEAD)

mkdir -p .reference/native-cname-negative-runs
record=$(mktemp -d .reference/native-cname-negative-runs/capture.XXXXXX)
printf 'build: cargo +1.99.1 build --locked --offline -p tdnsd\n' > "$record/build-provenance.txt"
cargo +1.99.1 build --locked --offline -p tdnsd > "$record/build.log" 2>&1
test "$(git rev-parse HEAD)" = "$source_commit"
binary_sha=$(sha256sum target/debug/tdnsd | cut -d' ' -f1)
printf 'daemon_sha256: %s\n' "$binary_sha" >> "$record/build-provenance.txt"
parent_netns=$(readlink /proc/self/ns/net)

first=$(TDNS_CNAME_PARENT_NETNS="$parent_netns" unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_cname_negative.py target/debug/tdnsd)
printf '%s\n' "$first" > "$record/first.path"
test "$(sha256sum target/debug/tdnsd | cut -d' ' -f1)" = "$binary_sha"
test "$(git rev-parse HEAD)" = "$source_commit"

second=$(TDNS_CNAME_PARENT_NETNS="$parent_netns" unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_cname_negative.py target/debug/tdnsd)
printf '%s\n' "$second" > "$record/second.path"
test "$(sha256sum target/debug/tdnsd | cut -d' ' -f1)" = "$binary_sha"
test "$(git rev-parse HEAD)" = "$source_commit"

python3 -B tools/reference/replay_native_cname_negative.py --compare "$first" "$second" \
    > "$record/comparison.json"
cat "$record/comparison.json"
printf 'ignored run directory: %s\n' "$record"
