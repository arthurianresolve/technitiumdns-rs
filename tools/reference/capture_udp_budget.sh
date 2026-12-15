#!/usr/bin/env bash
# Run each pinned original server instance in a fresh loopback-only network.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
mkdir -p .reference/udp-budget-runs
record=$(mktemp -d "$root/.reference/udp-budget-runs/run.XXXXXX")
printf 'Q021 capture directory %s\n' "$record"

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

manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
outer_ns=$(readlink /proc/self/ns/net)
for capture in a b; do
    mkdir "$record/config-$capture"
    timeout 25 unshare --user --map-root-user --net -- sh -ec '
        ip link set lo up
        exec "$@"
    ' udp-budget "$dotnet" "$record/bin/UdpBudget.dll" "$record/config-$capture" "$outer_ns" "$manifest" \
        >"$record/reference-$capture.jsonl" 2>"$record/reference-$capture.stderr"
done

cargo +1.99.1 test --locked --offline -p tdns-transport --test udp_budget \
    s03_udp_00 -- --nocapture >"$record/rust.log" 2>&1
sed -n -E '/^\{"(id|service_id|soa_id)":/p' "$record/rust.log" >"$record/rust.jsonl"
python3 tools/reference/compare_udp_budget.py "$record"
