#!/usr/bin/env bash
# Run each pinned original server instance in a fresh loopback-only network.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
run_root=${TDNS_UDP_BUDGET_RUNS_DIR:-"$root/.reference/udp-budget-runs"}
mkdir -p "$run_root"
record=$(mktemp -d "$run_root/run.XXXXXX")
printf 'Q021 capture directory %s\n' "$record"

git rev-parse HEAD > "$record/source"
export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7

"$dotnet" build tools/reference/UdpBudget/UdpBudget.csproj -c Release -p:RestoreLockedMode=true \
    -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" \
    -o "$record/bin" >"$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

python3 -B fuzz/udp_budget_cases.py
manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
outer_ns=$(readlink /proc/self/ns/net)
for capture in a b; do
    mkdir "$record/config-$capture"
    timeout 180 unshare --user --map-root-user --net -- sh -ec '
        ip link set lo up
        exec "$@"
    ' udp-budget "$dotnet" "$record/bin/UdpBudget.dll" "$record/config-$capture" "$outer_ns" "$manifest" \
        "$root/fuzz/udp-budget.tsv" "$root/evidence/s04/core-wire-reference.json" \
        "$root/fuzz/udp-response-budget-dnssec.tsv" "$root" \
        >"$record/reference-$capture.jsonl" 2>"$record/reference-$capture.stderr"
done

rustc +1.99.1 -vV > "$record/rustc"
cargo +1.99.1 test --locked --offline -p tdns-transport --test udp_budget \
    --no-run --message-format=json >"$record/artifacts.jsonl" 2>"$record/rust-build.log"
binary=$(python3 - "$record/artifacts.jsonl" <<'PYTHON'
import json
import sys
with open(sys.argv[1]) as source:
    binary, = [event["executable"] for event in map(json.loads, source)
               if event.get("executable") and event["target"]["name"] == "udp_budget"]
print(binary)
PYTHON
)
cp "$binary" "$record/udp-budget"
timeout 30 unshare --user --map-root-user --net -- sh -ec '
    ip link set lo up
    exec "$@"
' udp-budget "$record/udp-budget" s03_udp_00 --nocapture --test-threads=1 >"$record/rust.log" 2>&1
test "$(cat "$record/source")" = "$(git rev-parse HEAD)"
sed -n -E 's/^test [^ ]+ \.\.\. //; /^\{"(id|service_id|soa_id|boundary|dnssec_boundary)":/p' "$record/rust.log" >"$record/rust.jsonl"
python3 tools/reference/compare_udp_budget.py "$record"
