#!/usr/bin/env bash
# S05-ECS-001 and S05-NEG-MINIMIZED-001. Retain every attempt privately.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export PYTHONDONTWRITEBYTECODE=1 CARGO_INCREMENTAL=0
commit=$(git rev-parse HEAD)
check_checkout() {
    test "$(git rev-parse HEAD)" = "$commit"
    test -z "$(git status --porcelain --untracked-files=all)"
    test -z "$(git ls-files --others --ignored --exclude-standard -- .cargo)"
}
check_checkout
mkdir -p .reference
work=$(mktemp -d "$PWD/.reference/native-route-pairs.XXXXXXXX")
printf 'Private capture directory %s\n' "$work"
out="$work/native-route-pairs-${commit:0:8}"
mkdir "$out"
# Keep Cargo's dependency cache across attempts. Both feature sets produce
# release/tdnsd, so hold the lock through each copy, including the peer.
# The two passes below only read executables in this private run directory.
peer="$work/peer"
(
    flock -x 9
    export CARGO_TARGET_DIR="$PWD/.reference/native-route-target"
    cargo +1.99.1 build --release --locked --offline -p tdnsd
    cp "$CARGO_TARGET_DIR/release/tdnsd" "$work/stock"
    cargo +1.99.1 build --release --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
    cp "$CARGO_TARGET_DIR/release/tdnsd" "$work/iterative"
    CARGO_PROFILE_DEV_DEBUG=0 cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
    cp "$CARGO_TARGET_DIR/debug/tdns-resolver-spike" "$peer"
) 9>>"$PWD/.reference/native-route-build.lock"
sha256sum "$work/stock" "$work/iterative" "$peer" > "$work/executables"
outer=$(readlink /proc/self/ns/net)
export TDNS_ECS_PARENT_NETNS="$outer"
run_isolated() {
    timeout 240 unshare -Urn sh -ec 'ip link set lo up; exec python3 -B "$@"' sh "$@"
}
# Start the denial passes together. Linux can recycle a namespace inode
# after the last process exits, which would invalidate a sequential pair.
capture_pass() {
    local part=$1 report
    run_isolated tools/reference/replay_iterative_nxdomain.py \
        "$work/iterative" "$peer" "$outer" --output "$out/iterative-nxdomain-$part.json"
    report=$(run_isolated tools/reference/replay_native_ecs_cap_zero.py "$work/stock")
    cp "$report" "$out/cap-zero-$part.json"
    run_isolated tools/reference/replay_iterative_unsolicited_ecs.py \
        "$work/iterative" "$peer" "$outer" "$out/iterative-ecs-$part.json"
    sha256sum --check "$work/executables"
    check_checkout
}
check_checkout
pids=()
for part in a b; do
    capture_pass "$part" > "$work/pass-$part.log" 2>&1 &
    pids+=("$!")
done
# Reap both passes even on failure. Keep the two logs with their raw runs.
failed=0
for pid in "${pids[@]}"; do
    wait "$pid" || failed=1
done
if ((failed)); then
    cat "$work"/pass-*.log >&2
    exit 1
fi
check_checkout
python3 -B - "$out" "$commit" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, 'tools/reference')
from verify_native_route_pairs import compare
compare(Path(sys.argv[1]), sys.argv[2])
PY
printf 'Verified private observations for review in %s\n' "$out"
