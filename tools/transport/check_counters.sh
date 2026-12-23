#!/usr/bin/env bash
# S03-TRANSPORT-COUNTERS-001: ordinary controls and isolated source failures.
set -euo pipefail
cd "$(dirname "$0")/../.."

cargo +1.99.1 test -p tdns-transport --test counters --locked --offline
outer=$(readlink /proc/self/ns/net)
for repetition in a b; do
    timeout 30 unshare --user --map-root-user --net -- sh -ec '
        ip link set lo up
        export S03_COUNTERS_OUTER_NETNS=$1
        cargo +1.99.1 test -p tdns-transport --test counters --locked --offline \
            s03_transport_counters_001_source_bind_failures_are_counted -- --ignored --exact
    ' counters "$outer"
done
cargo +1.99.1 test -p tdnsd --test transport_counters --locked --offline
