#!/usr/bin/env bash
# S06. Use a private, loopback-only Linux namespace. Port 53 is the child peer.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
daemon=${TDNS_NATIVE_DAEMON:-target/debug/tdnsd}
test -x "$daemon"
record=$(mktemp)
trap 'rm -f "$record"' EXIT
python3 -B -m unittest discover -s tools/reference -p 'test_native_routes.py'
for pass in 1 2; do
    python3 -Bu tools/reference/replay_native_routes.py "$daemon" >"$record"
    python3 -B tools/reference/compare_native_routes.py compare "$record"
    python3 -Bu tools/reference/replay_referral.py "$daemon" >"$record"
    python3 -B tools/reference/compare_referral.py compare "$record"
    cargo +1.99.1 test --locked --offline -p tdnsd --test authority admission:: \
        -- --nocapture --test-threads=1 >"$record"
    python3 -B tools/reference/compare_native_admission.py compare "$record"
    python3 -Bu tools/reference/replay_authority_forwarding.py "$daemon"
done
