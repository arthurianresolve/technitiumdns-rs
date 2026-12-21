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
test "$(python3 -B tools/reference/replay_native_stale_referral.py --check-sources)" = "$source_commit"
git diff --quiet HEAD -- tools/reference/capture_stale_referral_cache.sh \
    tools/reference/observe_stale_referral_cache.py \
    tools/reference/stale_referral_cache_observer.rs
parent_netns=$(readlink /proc/self/ns/net)

stock_a="evidence/s05/resolver-stale-referral-daemon-current-$short_commit-a.json"
stock_b="evidence/s05/resolver-stale-referral-daemon-current-$short_commit-b.json"
report_a="evidence/s05/resolver-stale-referral-cache-$short_commit-a.json"
report_b="evidence/s05/resolver-stale-referral-cache-$short_commit-b.json"
summary="evidence/s05/resolver-stale-referral-cache-$short_commit.json"
for path in "$stock_a" "$stock_b" "$report_a" "$report_b" "$summary"; do
    if test -e "$path"; then
        printf 'refusing to overwrite stale-referral evidence: %s\n' "$path" >&2
        exit 1
    fi
done

mkdir -p .reference/stale-referral-cache-observer
record=$(mktemp -d "$PWD/.reference/stale-referral-cache-observer/capture.XXXXXX")
source="$record/source"
git worktree add --detach "$source" "$source_commit" >"$record/worktree.log" 2>&1
trap 'git worktree remove --force "$source" >/dev/null 2>&1 || true' EXIT

export CARGO_TARGET_DIR="$record/target" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
(cd "$source" && cargo +1.99.1 build --locked --offline -p tdnsd \
    > "$record/stock-build.log" 2>&1)
stock_binary="$record/stock-tdnsd"
cp "$CARGO_TARGET_DIR/debug/tdnsd" "$stock_binary"
stock_sha=$(sha256sum "$stock_binary" | cut -d' ' -f1)
printf '%s\n' "$stock_sha" > "$record/stock-daemon.sha256"
stock_first=$(TDNS_STALE_REFERRAL_SOURCE_COMMIT="$source_commit" \
    TDNS_STALE_PARENT_NETNS="$parent_netns" \
    unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_stale_referral.py "$stock_binary" \
    2> "$record/stock-first.log")
stock_second=$(TDNS_STALE_REFERRAL_SOURCE_COMMIT="$source_commit" \
    TDNS_STALE_PARENT_NETNS="$parent_netns" \
    unshare --user --map-root-user --net -- \
    python3 -B tools/reference/replay_native_stale_referral.py "$stock_binary" \
    2> "$record/stock-second.log")
test "$(sha256sum "$stock_binary" | cut -d' ' -f1)" = "$stock_sha"
python3 -B tools/reference/replay_native_stale_referral.py --compare \
    "$stock_first" "$stock_second" > "$record/stock-comparison.json"
cp "$stock_first" "$stock_a"
cp "$stock_second" "$stock_b"

python3 -B tools/reference/observe_stale_referral_cache.py --instrument "$source" \
    > "$record/instrumented-pool.sha256"
cp "$source/crates/tdns-resolver/src/pool.rs" "$record/instrumented-pool.rs"
(cd "$source" && cargo +1.99.1 build --locked --offline -p tdnsd \
    > "$record/build.log" 2>&1)
binary="$record/target/debug/tdnsd"
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
test "$binary_sha" != "$stock_sha"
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
cp "$first_path" "$report_a"
cp "$second_path" "$report_b"
python3 -B tools/reference/observe_stale_referral_cache.py --verify \
    "$report_a" "$report_b" "$record/first.log" "$record/second.log" \
    "$stock_a" "$stock_b" \
    "$record/instrumented-daemon.sha256" \
    > "$record/observation.json"
cp "$record/observation.json" "$summary"
cat "$summary"
printf 'ignored observer build and logs: %s\n' "$record"
