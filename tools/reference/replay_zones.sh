#!/usr/bin/env bash
# Run in a private Linux namespace with only loopback and cached Cargo dependencies.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
record=$(mktemp)
trap 'rm -f "$record"' EXIT
for pass in 1 2; do
    # Exercise the store with the daemon's standard-library dependency features.
    cargo +1.99.1 test --locked --offline -p tdnsd -p tdns-authority --lib store::tests::publication \
        -- --nocapture --test-threads=1 > "$record"
    cargo +1.99.1 test --locked --offline -p tdnsd --test authority \
        -- --nocapture --test-threads=1 publication:: delegation:: >> "$record"
    python3 -B tools/reference/compare_zones.py compare "$record"
done
