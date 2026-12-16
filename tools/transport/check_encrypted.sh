#!/usr/bin/env bash
# S03-EARLY-002. Separate processes keep process CPU and Linux VmHWM independent.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
[[ $(uname -s) == Linux ]] || { echo "Linux procfs required" >&2; exit 1; }
for protocol in dot doh2 doq doh3; do
    result=$(cargo +1.99.1 test --release --locked --offline -p tdns-transport \
        --test encrypted -- --ignored --exact "pressure::$protocol" --nocapture)
    printf '%s\n' "$result"
    grep -q '^test result: ok. 1 passed;' <<<"$result"
    grep -q 'S03-EARLY-002 ' <<<"$result"
done
