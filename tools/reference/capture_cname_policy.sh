#!/usr/bin/env bash
# Observe the original CNAME chain and each forwarder call in isolated processes.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
case "${1:-}" in
    '') inputs="$root/evidence/s04/cname-inputs.json" ;;
    --advanced) inputs="$root/evidence/s04/cname-advanced-inputs.json" ;;
    *) echo 'usage: tools/reference/capture_cname_policy.sh [--advanced]' >&2; exit 2 ;;
esac
test "$#" -le 1
mkdir -p .reference/cname-runs
record=$(mktemp -d "$root/.reference/cname-runs/run.XXXXXX")
printf 'CNAME policy capture directory %s\n' "$record"

export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7

reference="$root/.reference/DnsServer/DnsServerCore/bin/Release"
options=(-c Release -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project")
extra=()
if [[ ${1:-} == --advanced ]]; then
    git -C .reference/DnsServer diff --exit-code HEAD -- Apps/AdvancedBlockingApp DnsServerCore.ApplicationCommon
    "$dotnet" build .reference/DnsServer/Apps/AdvancedBlockingApp/AdvancedBlockingApp.csproj \
        "${options[@]}" -o "$record/app" >"$record/app-build.log" 2>&1
    extra=("$record/app" "$root/evidence/s04/advanced-wire-reference.json")
fi
"$dotnet" build tools/reference/CnamePolicy/CnamePolicy.csproj "${options[@]}" \
    -p:ReferenceBin="$reference" -o "$record/bin" >"$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"
manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
outer_ns=$(readlink /proc/self/ns/net)
for capture in a b; do
    mkdir "$record/config-$capture"
    timeout 60 unshare --user --map-root-user --net -- bash -ec 'ip link set lo up; exec "$@"' cname-probe \
        "$dotnet" "$record/bin/CnamePolicy.dll" "$outer_ns" "$manifest" "$inputs" "$record/config-$capture" "${extra[@]}" \
        >"$record/reference-$capture.jsonl" 2>"$record/reference-$capture.stderr"
done
python3 tools/reference/compare_cname_policy.py "$record" "$inputs"
