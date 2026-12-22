#!/usr/bin/env bash
# Run from the repository root in a private loopback-only namespace.
set -euo pipefail
binary=${1:?daemon path}
trial=${2:?cache trial path}
record=${3:?fresh run directory}
[[ $(awk -F: 'NR>2 {gsub(/ /,"",$1); print $1}' /proc/net/dev) == lo ]]
mkdir -p "$record"
# Reserve the raw inputs together so a retry cannot truncate an earlier run.
mkdir "$record/raw"
python3 -Bu tools/perf/profile_forwarding_tls.py --binary "$binary" --runs 3 --questions 64 > "$record/raw/dot.jsonl"
python3 -Bu tools/perf/check_warm_cache.py "$binary" --queries 100 > "$record/raw/warm-cache.json"
python3 -Bu tools/perf/run_operational_trials.py --binary "$binary" --cache-trial "$trial" \
    --profile "$record/raw/dot.jsonl" --warm-cache "$record/raw/warm-cache.json" \
    --output-dir "$record/published" > "$record/raw/operations.jsonl"
python3 -Bu tools/perf/forwarder_trials.py --binary "$binary" > "$record/raw/forwarder-trials.json"
