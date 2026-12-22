#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

manifest=tools/transport/destination-counter/Cargo.toml
mkdir -p .reference
cargo +1.99.1 build --manifest-path "$manifest" --locked --offline
binary=$PWD/tools/transport/destination-counter/target/debug/s03-destination-counter
run=$(mktemp -d "$PWD/.reference/s03-destination-counter.XXXXXX")
outer=$(readlink /proc/self/ns/net)
for repetition in a b; do
    timeout 20 unshare --user --map-root-user --net -- sh -ec '
        ip link set lo up
        ip -6 addr add fe80::53/64 dev lo nodad
        exec "$1" "$2"
    ' probe "$binary" "$outer" >"$run/$repetition.tsv"
done
python3 -B tools/transport/check_destination_counters.py "$run" "$binary"
echo "$run"
