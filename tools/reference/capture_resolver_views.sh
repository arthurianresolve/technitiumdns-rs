#!/usr/bin/env bash
# Capture concurrent view routing through the pinned app and original server.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
test "$#" -eq 0
mkdir -p .reference/resolver-views-runs
record=$(mktemp -d "$root/.reference/resolver-views-runs/run.XXXXXX")
printf 'Resolver view capture directory %s\n' "$record"

export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7
git -C .reference/DnsServer diff --exit-code HEAD -- Apps/AdvancedForwardingApp DnsServerCore.ApplicationCommon

reference="$root/.reference/DnsServer/DnsServerCore/bin/Release"
options=(-c Release -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project")
"$dotnet" build .reference/DnsServer/Apps/AdvancedForwardingApp/AdvancedForwardingApp.csproj \
    "${options[@]}" -o "$record/app" >"$record/app-build.log" 2>&1
cp "$reference/DnsServerCore.ApplicationCommon.dll" "$record/app/"
"$dotnet" build tools/reference/ResolverViews/ResolverViews.csproj "${options[@]}" \
    -p:ReferenceBin="$reference" -p:AppBin="$record/app" -o "$record/bin" >"$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"
app_sha=$(sha256sum "$record/app/AdvancedForwardingApp.dll" | cut -d ' ' -f1)
expected_app=$(python3 -c 'import json; d=json.load(open("evidence/s04/forwarding-reference.json")); print(next(a["sha256"] for a in d["provenance"]["assemblies"] if a["identity"].startswith("AdvancedForwardingApp, ")) )')
test "$app_sha" = "$expected_app"

manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
common="$root/evidence/s04/core-wire-reference.json"
inputs="$root/evidence/s05/resolver-views-inputs.json"
outer_ns=$(readlink /proc/self/ns/net)
count=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["trials"]))' "$inputs")
for capture in a b; do
    for ((index=0; index<count; index++)); do
        trial="$record/$capture-$index"
        mkdir -p "$trial/config"
        timeout 20 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; exec "$@"' resolver-views \
            "$dotnet" "$record/bin/ResolverViews.dll" "$outer_ns" "$manifest" "$common" "$inputs" \
            "$index" "$app_sha" "$trial/config" >"$trial/reference.jsonl" 2>"$trial/reference.stderr"
    done
done
python3 tools/reference/compare_resolver_views.py "$record" "$inputs"
