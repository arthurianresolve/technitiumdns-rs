#!/usr/bin/env bash
# Observe Q027 cache state in a disposable daemon overlay; preserve stock bytes.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin dev --quiet
git merge-base --is-ancestor origin/dev HEAD
git diff --quiet HEAD -- crates vendor Cargo.toml Cargo.lock rust-toolchain.toml
test -z "$(git ls-files --others --exclude-standard -- crates vendor)"
source_commit=$(git rev-parse HEAD)
short_commit=${source_commit:0:7}
test "$(python3 -B tools/reference/replay_native_stale_referral.py --check-sources)" = "$source_commit"
git diff --quiet HEAD -- tools/reference/capture_stale_referral_cache.sh \
    tools/reference/observe_stale_referral_cache.py \
    tools/reference/stale_referral_cache_observer.rs tools/reference/replay_stale_referral_recovery.py
parent_netns=$(readlink /proc/self/ns/net)

stock_a="resolver-stale-referral-daemon-current-$short_commit-a.json"
stock_b="resolver-stale-referral-daemon-current-$short_commit-b.json"
report_a="resolver-stale-referral-cache-$short_commit-a.json"
report_b="resolver-stale-referral-cache-$short_commit-b.json"
summary="resolver-stale-referral-cache-$short_commit.json"
recovery_report="resolver-stale-referral-recovery-$short_commit.json"
for path in "$recovery_report" "$stock_a" "$stock_b" "$report_a" "$report_b" "$summary"; do
    if test -e "evidence/s05/$path"; then
        printf 'refusing to overwrite stale-referral evidence: %s\n' "$path" >&2
        exit 1
    fi
done

mkdir -p .reference/stale-referral-cache-observer .reference/native-stale-referral-runs
record=$(mktemp -d "$PWD/.reference/stale-referral-cache-observer/capture.XXXXXX")
source="$record/source"
git worktree add --detach --no-checkout "$source" "$source_commit" >"$record/worktree.log" 2>&1
trap 'git worktree remove --force "$source" >/dev/null 2>&1 || true' EXIT

# Only the build inputs are needed in the disposable observer checkout.
git -C "$source" sparse-checkout set --cone crates vendor .cargo
git -C "$source" checkout --detach "$source_commit" >>"$record/worktree.log" 2>&1

export CARGO_TARGET_DIR="$record/target" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
(cd "$source" && cargo +1.99.1 build --locked --offline -p tdnsd \
    > "$record/stock-build.log" 2>&1)
stock_binary="$record/stock-tdnsd"
cp "$CARGO_TARGET_DIR/debug/tdnsd" "$stock_binary"
stock_sha=$(sha256sum "$stock_binary" | cut -d' ' -f1)
printf '%s\n' "$stock_sha" > "$record/stock-daemon.sha256"
replay() {
    TDNS_STALE_REFERRAL_SOURCE_COMMIT="$source_commit" TDNS_STALE_PARENT_NETNS="$parent_netns" \
        unshare --user --map-root-user --net -- \
        python3 -B tools/reference/replay_native_stale_referral.py "$1" 2> "$record/$2.log"
}
stock_first=$(replay "$stock_binary" stock-first)
stock_second=$(replay "$stock_binary" stock-second)
test "$(sha256sum "$stock_binary" | cut -d' ' -f1)" = "$stock_sha"
python3 -B tools/reference/replay_native_stale_referral.py --compare \
    "$stock_first" "$stock_second" > "$record/stock-comparison.json"
cp "$stock_first" "$record/$stock_a"
cp "$stock_second" "$record/$stock_b"

python3 -B tools/reference/observe_stale_referral_cache.py --observe-reads --instrument "$source" \
    > "$record/instrumented-pool.sha256"
cp "$source/crates/tdns-resolver/src/pool.rs" "$record/instrumented-pool.rs"
(cd "$source" && cargo +1.99.1 build --locked --offline -p tdnsd \
    > "$record/build.log" 2>&1)
binary="$record/target/debug/tdnsd"
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
test "$binary_sha" != "$stock_sha"
printf '%s\n' "$binary_sha" > "$record/instrumented-daemon.sha256"

first_path=$(replay "$binary" first)
second_path=$(replay "$binary" second)

test "$(sha256sum "$binary" | cut -d' ' -f1)" = "$binary_sha"
cp "$first_path" "$record/$report_a"
cp "$second_path" "$record/$report_b"
python3 -B tools/reference/observe_stale_referral_cache.py --observe-reads --verify \
    "$record/$report_a" "$record/$report_b" "$record/first.log" "$record/second.log" \
    "$record/$stock_a" "$record/$stock_b" "$record/instrumented-daemon.sha256" \
    > "$record/$summary"

# Exercise replacement after either eligibility or the retry deadline expires.
recovery=tools/reference/replay_stale_referral_recovery.py
for variant in stock instrumented; do
    trial_binary=$stock_binary
    if [[ $variant == instrumented ]]; then trial_binary=$binary; fi
    TDNS_STALE_PARENT_NETNS="$parent_netns" unshare --user --map-root-user --net -- \
        python3 -B "$recovery" "$trial_binary" > "$record/$variant-recovery.jsonl" \
        2> "$record/$variant-recovery.log"
done
python3 -B "$recovery" --record-recovery "$record/stock-recovery.jsonl" \
    "$record/instrumented-recovery.jsonl" "$record/instrumented-recovery.log" \
    "$record/$summary" > "$record/$recovery_report"

# Publish only verified files, with the summary last. Concurrent captures
# for the same commit contend on the first link and cannot overwrite it.
for path in "$stock_a" "$stock_b" "$report_a" "$report_b" "$recovery_report" "$summary"; do
    ln -- "$record/$path" "evidence/s05/$path"
done
cat "$record/$summary"
printf 'ignored observer build and logs: %s\n' "$record"
