#!/usr/bin/env bash
# Compare two fresh, in-memory decoder runs using only cached Rust dependencies.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
record=$(mktemp)
trap 'rm -f "$record"' EXIT
for pass in 1 2; do
    cargo +1.99.1 test --locked --offline -p tdns-wire --test decode_reference \
        -- --nocapture > "$record"
    cargo +1.99.1 test --locked --offline -p tdns-wire --lib q036 \
        -- --nocapture --test-threads=1 >> "$record"
    python3 -B tools/reference/compare_decode.py compare "$record"
done
