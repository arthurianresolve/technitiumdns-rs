#!/usr/bin/env bash
# S05-STALE-002 native candidate: repeat in two fresh loopback-only namespaces.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
source_commit=$(python3 -B tools/reference/replay_native_stale_referral.py --check-sources)

mkdir -p .reference/native-stale-referral-runs
record_dir=$(mktemp -d .reference/native-stale-referral-runs/capture.XXXXXX)
build_dir="$record_dir/target"
binary="$build_dir/debug/tdnsd"
printf 'build: CARGO_TARGET_DIR=%s CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.99.1 build --locked --offline -p tdnsd\n' "$build_dir" \
    >"$record_dir/build-provenance.txt"
printf 'source_commit: %s\n' "$source_commit" >>"$record_dir/build-provenance.txt"
CARGO_TARGET_DIR="$build_dir" CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 \
    cargo +1.99.1 build --locked --offline -p tdnsd \
    >"$record_dir/build.log" 2>&1
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
printf 'daemon_sha256: %s\n' "$binary_sha" >>"$record_dir/build-provenance.txt"
parent_netns=$(readlink /proc/self/ns/net)

first=$(TDNS_STALE_REFERRAL_SOURCE_COMMIT="$source_commit" TDNS_STALE_PARENT_NETNS="$parent_netns" \
    unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_stale_referral.py "$binary")
printf '%s\n' "$first" >"$record_dir/first.path"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

second=$(TDNS_STALE_REFERRAL_SOURCE_COMMIT="$source_commit" TDNS_STALE_PARENT_NETNS="$parent_netns" \
    unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_stale_referral.py "$binary")
printf '%s\n' "$second" >"$record_dir/second.path"
test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"

python3 -B tools/reference/replay_native_stale_referral.py --compare "$first" "$second" \
    >"$record_dir/comparison.json"
cat "$record_dir/comparison.json"
printf 'ignored run directory: %s\n' "$record_dir"
