#!/usr/bin/env bash
# S05-ECS-001: two independent loopback-only Rust iterative resolver replays.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
python3 -B tools/reference/check_iterative_ecs_candidate.py --check-sources

mkdir -p .reference/native-iterative-ecs-runs
record_dir=$(mktemp -d .reference/native-iterative-ecs-runs/run.XXXXXX)
printf 'ignored run directory: %s\n' "$record_dir"
daemon_target="$record_dir/daemon-target"
peer_target="$record_dir/peer-target"
daemon="$daemon_target/debug/tdnsd"
peer="$peer_target/debug/tdns-resolver-spike"
source_commit=$(git rev-parse HEAD)
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
printf 'CARGO_PROFILE_DEV_DEBUG=%s\nCARGO_INCREMENTAL=%s\n' \
    "$CARGO_PROFILE_DEV_DEBUG" "$CARGO_INCREMENTAL" >"$record_dir/build-provenance.txt"

printf 'CARGO_TARGET_DIR=%s cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots\n' \
    "$daemon_target" >>"$record_dir/build-provenance.txt"
CARGO_TARGET_DIR="$daemon_target" cargo +1.99.1 build --locked --offline \
    -p tdnsd --features tdns-resolver/fixture-roots >"$record_dir/daemon-build.log" 2>&1
printf 'CARGO_TARGET_DIR=%s cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation\n' \
    "$peer_target" >>"$record_dir/build-provenance.txt"
CARGO_TARGET_DIR="$peer_target" cargo +1.99.1 build --locked --offline \
    --manifest-path tools/resolver-spike/Cargo.toml --features validation \
    >"$record_dir/peer-build.log" 2>&1

daemon_sha=$(sha256sum "$daemon" | cut -d' ' -f1)
peer_sha=$(sha256sum "$peer" | cut -d' ' -f1)
printf 'daemon_sha256: %s\npeer_sha256: %s\n' "$daemon_sha" "$peer_sha" \
    >>"$record_dir/build-provenance.txt"
parent_netns=$(readlink /proc/self/ns/net)
test "$(git rev-parse HEAD)" = "$source_commit"

for pass in a b; do
    report="$record_dir/report-$pass.json"
    unshare --user --map-root-user --net -- sh -ec \
        'ip link set lo up; python3 -B tools/reference/replay_iterative_unsolicited_ecs.py "$1" "$2" "$3" "$4"' \
        sh "$daemon" "$peer" "$parent_netns" "$report" \
        >"$record_dir/run-$pass.log" 2>&1
    test "$(sha256sum "$daemon" | cut -d' ' -f1)" = "$daemon_sha"
    test "$(sha256sum "$peer" | cut -d' ' -f1)" = "$peer_sha"
    test "$(git rev-parse HEAD)" = "$source_commit"
done

python3 -B tools/reference/check_iterative_ecs_candidate.py \
    --compare "$record_dir/report-a.json" "$record_dir/report-b.json" \
    >"$record_dir/comparison.json"
cat "$record_dir/comparison.json"
printf 'ignored run directory: %s\n' "$record_dir"
