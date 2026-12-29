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
export CARGO_TARGET_DIR="$work/target"
cargo +1.99.1 build --release --locked --offline -p tdnsd
cp "$CARGO_TARGET_DIR/release/tdnsd" "$work/stock"
# Only the iterative cases can use the development-only root zone.
cargo +1.99.1 build --release --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
cp "$CARGO_TARGET_DIR/release/tdnsd" "$work/iterative"
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
peer="$CARGO_TARGET_DIR/debug/tdns-resolver-spike"
sha256sum "$work/stock" "$work/iterative" "$peer" > "$work/executables"
outer=$(readlink /proc/self/ns/net)
export TDNS_ECS_PARENT_NETNS="$outer"
run_isolated() {
    timeout 240 unshare -Urn sh -ec 'ip link set lo up; exec python3 -B "$@"' sh "$@"
}
for part in a b; do
    check_checkout
    report=$(run_isolated tools/reference/replay_native_ecs_cap_zero.py "$work/stock")
    cp "$report" "$out/cap-zero-$part.json"
    run_isolated tools/reference/replay_iterative_unsolicited_ecs.py \
        "$work/iterative" "$peer" "$outer" "$out/iterative-ecs-$part.json"
    sha256sum --check "$work/executables"
done
# Linux can recycle a namespace inode as soon as the last process exits.
# Run both denial passes together so their namespace identities stay distinct.
denial_pids=()
for part in a b; do
    run_isolated tools/reference/replay_iterative_nxdomain.py \
        "$work/iterative" "$peer" "$outer" --output "$out/iterative-nxdomain-$part.json" \
        > "$work/iterative-nxdomain-$part.log" 2>&1 &
    denial_pids+=("$!")
done
failed=0
for pid in "${denial_pids[@]}"; do
    wait "$pid" || failed=1
done
if ((failed)); then
    cat "$work"/iterative-nxdomain-*.log >&2
    exit 1
fi
sha256sum --check "$work/executables"
check_checkout
python3 -B - "$out" "$commit" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, 'tools/reference')
from verify_native_route_pairs import compare
compare(Path(sys.argv[1]), sys.argv[2])
PY
printf 'Verified private observations for review in %s\n' "$out"
