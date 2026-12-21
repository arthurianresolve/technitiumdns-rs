#!/usr/bin/env bash
# Observe Q027 cache state in a disposable daemon overlay; preserve stock bytes.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin dev --quiet
git merge-base --is-ancestor origin/dev HEAD
git diff --quiet HEAD -- crates vendor Cargo.toml Cargo.lock rust-toolchain.toml
test -z "$(git ls-files --others --exclude-standard -- crates vendor)"
source_commit=$(git rev-parse HEAD)
short_commit=$(git rev-parse --short=7 HEAD)
parent_netns=$(readlink /proc/self/ns/net)

mkdir -p .reference/stale-referral-cache-observer
record=$(mktemp -d "$PWD/.reference/stale-referral-cache-observer/capture.XXXXXX")
source="$record/source"
git worktree add --detach "$source" "$source_commit" >"$record/worktree.log" 2>&1
trap 'git worktree remove --force "$source" >/dev/null 2>&1 || true' EXIT

python3 -B tools/reference/observe_stale_referral_cache.py --instrument "$source" \
    > "$record/instrumented-pool.sha256"
cp "$source/crates/tdns-resolver/src/pool.rs" "$record/instrumented-pool.rs"
export CARGO_TARGET_DIR="$record/target" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
(cd "$source" && cargo +1.99.1 build --locked --offline -p tdnsd \
    > "$record/build.log" 2>&1)
binary="$record/target/debug/tdnsd"
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
printf '%s\n' "$binary_sha" > "$record/instrumented-daemon.sha256"

first_path=$(TDNS_STALE_REFERRAL_SOURCE_COMMIT="$source_commit" \
    TDNS_STALE_PARENT_NETNS="$parent_netns" \
    unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_stale_referral.py "$binary" \
    2> "$record/first.log")
second_path=$(TDNS_STALE_REFERRAL_SOURCE_COMMIT="$source_commit" \
    TDNS_STALE_PARENT_NETNS="$parent_netns" \
    unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_stale_referral.py "$binary" \
    2> "$record/second.log")

test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"
report_a="evidence/s05/resolver-stale-referral-cache-$short_commit-a.json"
report_b="evidence/s05/resolver-stale-referral-cache-$short_commit-b.json"
cp "$first_path" "$report_a"
cp "$second_path" "$report_b"
python3 -B tools/reference/observe_stale_referral_cache.py --verify \
    "$report_a" "$report_b" "$record/first.log" "$record/second.log" \
    evidence/s05/resolver-stale-referral-daemon-current-e61150d-a.json \
    evidence/s05/resolver-stale-referral-daemon-current-e61150d-b.json \
    "$record/instrumented-daemon.sha256" \
    > "$record/observation.json"
cp "$record/observation.json" "evidence/s05/resolver-stale-referral-cache-$short_commit.json"
cat "evidence/s05/resolver-stale-referral-cache-$short_commit.json"
printf 'ignored observer build and logs: %s\n' "$record"
