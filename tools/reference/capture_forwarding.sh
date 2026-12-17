#!/usr/bin/env bash
# Observe the pinned Advanced Forwarding app's route selection in isolated processes.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
case "${1:-}" in
    '') inputs="$root/evidence/s04/forwarding-inputs.json" ;;
    --single-label-order) inputs="$root/evidence/s04/forwarding-single-label-inputs.json" ;;
    --adguard) inputs="$root/evidence/s04/forwarding-adguard-inputs.json" ;;
    --adguard-schemes) inputs="$root/evidence/s04/forwarding-adguard-schemes-inputs.json" ;;
    --rule-edges) inputs="$root/evidence/s04/forwarding-rule-edges-inputs.json" ;;
    --config-startup) inputs="$root/evidence/s04/forwarding-config-startup-inputs.json" ;;
    --config-domains) inputs="$root/evidence/s04/forwarding-config-domains-inputs.json" ;;
    --route-decisions) inputs="$root/evidence/s04/forwarding-route-decisions-inputs.json" ;;
    --multi-pattern) inputs="$root/evidence/s04/forwarding-multi-pattern-inputs.json" ;;
    --peer-broadcast) inputs="$root/evidence/s05/forwarding-peer-broadcast-inputs.json" ;;
    *) echo 'usage: tools/reference/capture_forwarding.sh [--single-label-order | --adguard | --adguard-schemes | --rule-edges | --config-startup | --config-domains | --route-decisions | --multi-pattern | --peer-broadcast]' >&2; exit 2 ;;
esac
test "$#" -le 1
mkdir -p .reference/forwarding-runs
record=$(mktemp -d "$root/.reference/forwarding-runs/run.XXXXXX")
printf 'Advanced Forwarding capture directory %s\n' "$record"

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
# MSBuild can copy dependencies beside the app. Use the reviewed common assembly at runtime.
cp "$reference/DnsServerCore.ApplicationCommon.dll" "$record/app/"
"$dotnet" build tools/reference/Forwarding/Forwarding.csproj "${options[@]}" \
    -p:ReferenceBin="$reference" -p:AppBin="$record/app" -o "$record/bin" >"$record/build.log" 2>&1
app_sha=$(sha256sum "$record/app/AdvancedForwardingApp.dll" | cut -d ' ' -f1)
common_sha=$(sha256sum "$reference/DnsServerCore.ApplicationCommon.dll" | cut -d ' ' -f1)
manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
outer_ns=$(readlink /proc/self/ns/net)
for capture in a b; do
    scratch=()
    if [[ ${1:-} == --adguard* || ${1:-} == --rule-edges ]]; then
        mkdir "$record/config-$capture"
        scratch=("$record/config-$capture")
    fi
    timeout 20 unshare --user --map-root-user --net -- \
        "$dotnet" "$record/bin/Forwarding.dll" "$outer_ns" "$manifest" "$app_sha" "$common_sha" "$inputs" "${scratch[@]}" \
        >"$record/reference-$capture.jsonl" 2>"$record/reference-$capture.stderr"
done
python3 tools/reference/compare_forwarding.py "$record" "$inputs"
