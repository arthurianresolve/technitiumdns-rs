#!/usr/bin/env bash
# Observe Q022 parsing and matching with the pinned original Core and Advanced Blocking app.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
mkdir -p .reference/policy-list-runs
record=$(mktemp -d "$root/.reference/policy-list-runs/run.XXXXXX")
printf 'Q022 list parser capture directory %s\n' "$record"

export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7
git -C .reference/DnsServer diff --exit-code HEAD -- Apps/AdvancedBlockingApp DnsServerCore.ApplicationCommon

reference="$root/.reference/DnsServer/DnsServerCore/bin/Release"
options=(-c Release -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project")
"$dotnet" build .reference/DnsServer/Apps/AdvancedBlockingApp/AdvancedBlockingApp.csproj \
    "${options[@]}" -o "$record/app" >"$record/app-build.log" 2>&1
"$dotnet" build tools/reference/PolicyLists/PolicyLists.csproj "${options[@]}" \
    -p:ReferenceBin="$reference" -p:AppBin="$record/app" -o "$record/bin" >"$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"
app_sha=$(sha256sum "$record/app/AdvancedBlockingApp.dll" | cut -d ' ' -f1)
common_sha=$(sha256sum "$reference/DnsServerCore.ApplicationCommon.dll" | cut -d ' ' -f1)
manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
inputs="$root/evidence/s04/list-inputs.json"
outer_ns=$(readlink /proc/self/ns/net)
for capture in a b; do
    mkdir "$record/config-$capture"
    timeout 20 unshare --user --map-root-user --net -- "$dotnet" "$record/bin/PolicyLists.dll" \
        "$record/config-$capture" "$outer_ns" "$manifest" "$inputs" "$app_sha" "$common_sha" \
        >"$record/reference-$capture.jsonl" 2>"$record/reference-$capture.stderr"
done
python3 tools/reference/compare_policy_lists.py "$record" "$inputs"
