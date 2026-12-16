#!/usr/bin/env bash
# Observe resolver source binding across an isolated client/peer veth pair.
set -euo pipefail

directory=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$directory/../.." && pwd)

wait_for_file() {
    local path=$1
    for _ in {1..100}; do
        [[ ! -e $path ]] || return 0
        sleep 0.05
    done
    printf 'Timed out waiting for %s\n' "$path" >&2
    return 1
}

if [[ ${1:-} != --inside ]]; then
    target="$directory/target"
    baseline="$root/evidence/s05/resolver-spike-egress.json"
    mkdir -p "$root/.reference/resolver-spike/egress"
    record=$(mktemp -d "$root/.reference/resolver-spike/egress/run.XXXXXX")
    printf 'Resolver egress probe directory %s\n' "$record"
    cargo +1.99.1 build --locked --offline --manifest-path "$directory/Cargo.toml" --target-dir "$target" \
        >"$record/build.stdout" 2>"$record/build.stderr"
    binary="$target/debug/tdns-resolver-spike"
    git -C "$root" rev-parse HEAD >"$record/commit.txt"
    git -C "$root" status --short >"$record/worktree.txt"
    rustc +1.99.1 -vV >"$record/rustc.txt"
    sha256sum "$directory/Cargo.toml" "$directory/Cargo.lock" "$directory/egress.sh" \
        "$directory/egress_peer.py" "$directory/src/adapter.rs" "$directory/src/egress_trials.rs" \
        "$directory/src/main.rs" "$binary" >"$record/sha256.txt"
    outer_ns=$(readlink /proc/self/ns/net)
    launcher=(unshare --user --map-root-user --net)
    if [[ ${TDNS_EGRESS_SUDO:-0} == 1 ]]; then
        launcher=(sudo unshare --net)
    fi
    for trial in a b; do
        mkdir "$record/$trial"
        timeout 30 "${launcher[@]}" -- bash "$directory/egress.sh" \
            --inside "$record/$trial" "$binary" "$outer_ns"
    done
    sha256sum --status --check "$record/sha256.txt"
    diff -u "$record/a/report.json" "$record/b/report.json"
    if [[ -f $baseline ]]; then
        diff -u "$baseline" "$record/a/report.json"
        printf 'Two isolated veth runs reproduced the recorded resolver egress observations.\n'
    else
        printf 'No baseline yet; review %s/a/report.json before recording it.\n' "$record" >&2
        exit 3
    fi
    exit
fi

record=$2
binary=$3
outer_ns=$4
if [[ $(readlink /proc/self/ns/net) == "$outer_ns" ]]; then
    echo 'Egress probe requires a fresh client network namespace' >&2
    exit 1
fi

unshare --net -- bash -c '
    set -euo pipefail
    printf "%s\n" "$$" >"$1/peer.pid"
    for _ in {1..100}; do
        if [[ -e $1/peer-configured ]]; then
            exec python3 "$2/egress_peer.py" serve "$1"
        fi
        sleep 0.05
    done
    exit 1
' peer "$record" "$directory" >"$record/peer.stdout" 2>"$record/peer.stderr" &
peer=$!
client=''
trap '[[ -z $client ]] || kill "$client" 2>/dev/null || true; kill "$peer" 2>/dev/null || true; wait "$peer" 2>/dev/null || true' EXIT
wait_for_file "$record/peer.pid"
[[ $(cat "$record/peer.pid") == "$peer" ]]
[[ $(readlink "/proc/$peer/ns/net") != "$(readlink /proc/self/ns/net)" ]]

ip link set lo up
ip link add tdns-node type veth peer name tdns-peer
ip link set tdns-peer netns "$peer"
ip link set tdns-node up
ip address add 192.0.2.10/24 dev tdns-node
ip address add 192.0.2.11/24 dev tdns-node
nsenter --target "$peer" --net ip link set lo up
nsenter --target "$peer" --net ip link set tdns-peer up
nsenter --target "$peer" --net ip address add 192.0.2.200/24 dev tdns-peer
touch "$record/peer-configured"
wait_for_file "$record/ready"

"$binary" "$outer_ns" --egress "$record" >"$record/client.json" 2>"$record/client.stderr" &
client=$!
wait_for_file "$record/remove-b"
ip address del 192.0.2.11/24 dev tdns-node
touch "$record/b-removed"
wait_for_file "$record/restore-b"
ip address add 192.0.2.11/24 dev tdns-node
touch "$record/b-restored"
wait "$client"
client=''
kill "$peer" 2>/dev/null || true
wait "$peer" 2>/dev/null || true
python3 "$directory/egress_peer.py" compare "$record" >"$record/report.json"
