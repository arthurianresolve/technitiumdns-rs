#!/usr/bin/env bash
# Replay the four scoped IPv6 listener cases over real UDP and TCP in a private namespace.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
mkdir -p .reference
record=$(mktemp -d "$root/.reference/scoped-listener.XXXXXX")
printf 'Scoped listener run directory %s\n' "$record"
outer=$(readlink /proc/self/ns/net)
timeout 90 unshare --user --map-root-user --net -- bash -ec '
    export TDNS_SCOPED_OUTER_NS=$1
    [[ $(readlink /proc/self/ns/net) != "$TDNS_SCOPED_OUTER_NS" ]]
    ip link set lo up
    ip -6 address add fe80::53/64 dev lo nodad
    ip -6 address add 2001:db8:1::7/64 dev lo nodad
    TDNS_SCOPED_LOOPBACK_ID=$(ip -o link show dev lo | cut -d: -f1)
    export TDNS_SCOPED_LOOPBACK_ID
    cargo +1.99.1 test --locked --offline -p tdnsd --test blocking \
        advanced_scoped_listener_reports_the_reference_group -- --ignored --exact --nocapture
' scoped-listener "$outer" 2>&1 | tee "$record/replay.log"
