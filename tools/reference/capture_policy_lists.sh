#!/usr/bin/env bash
# Observe Q022 parsing and matching with the pinned original Core and Advanced Blocking app.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
mode=${1:-parse}
usage() {
    echo 'usage: tools/reference/capture_policy_lists.sh [--refresh | --check-time | --core-wire | --core-report | --core-report-mode | --advanced-select | --advanced-select-ipv6 | --advanced-wire | --advanced-regex | --advanced-report | --advanced-report-mode]' >&2
    exit 2
}
[[ $# -le 1 ]] || usage
case "$mode" in
    parse|--refresh|--check-time|--core-wire|--core-report|--core-report-mode|--advanced-select|--advanced-select-ipv6|--advanced-wire|--advanced-regex|--advanced-report|--advanced-report-mode) ;;
    *) usage ;;
esac
mkdir -p .reference/policy-list-runs
record=$(mktemp -d "$root/.reference/policy-list-runs/run.XXXXXX")
printf 'S04 policy capture directory %s\n' "$record"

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
outer_ns=$(readlink /proc/self/ns/net)
if [[ $mode == --refresh || $mode == --check-time ]]; then
    inputs="$root/evidence/s04/list-refresh-inputs.json"
    for capture in a b; do
        mkdir "$record/config-$capture"
        # Expand variables in the child shell after entering the network namespace.
        # shellcheck disable=SC2016
        timeout 35 unshare --user --map-root-user --net -- bash -ec '
            run=$1; inputs=$2; dotnet=$3; program=$4; outer_ns=$5; manifest=$6; app_sha=$7; common_sha=$8; mode=$9
            ip link set lo up
            timing=(); program_mode=()
            if [[ $mode == --check-time ]]; then timing=(--timing); program_mode=(check-time); fi
            python3 tools/reference/policy_list_peer.py "$inputs" "$run" "${timing[@]}" >"$run/peer.log" 2>&1 &
            peer=$!
            trap '\''kill "$peer" 2>/dev/null || true; wait "$peer" 2>/dev/null || true'\'' EXIT
            for attempt in {1..100}; do
                [[ ! -s $run/peer-port ]] || break
                kill -0 "$peer"
                sleep 0.02
            done
            endpoint=http://127.0.0.1:$(cat "$run/peer-port")
            unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
            for phase in refresh restart; do
                "$dotnet" "$program" "$run" "$outer_ns" "$manifest" "$inputs" "$app_sha" "$common_sha" \
                    "$phase" "$endpoint" "${program_mode[@]}" >"$run/$phase.jsonl" 2>"$run/$phase.stderr"
            done
        ' policy-refresh "$record/config-$capture" "$inputs" "$dotnet" "$record/bin/PolicyLists.dll" \
            "$outer_ns" "$manifest" "$app_sha" "$common_sha" "$mode"
    done
    if [[ $mode == --check-time ]]; then
        python3 tools/reference/compare_policy_check_time.py "$record" "$inputs"
    else
        python3 tools/reference/compare_policy_refresh.py "$record" "$inputs"
    fi
    exit
fi

inputs="$root/evidence/s04/list-inputs.json"
extra=()
compare=compare_policy_lists.py
if [[ $mode == --core-wire ]]; then
    inputs="$root/evidence/s04/core-wire-inputs.json"
    extra=(core-wire)
    compare=compare_policy_wire.py
elif [[ $mode == --core-report || $mode == --core-report-mode ]]; then
    inputs="$root/evidence/s04/${mode#--}-inputs.json"
    extra=(core-wire)
    compare=compare_policy_report.py
elif [[ $mode == --advanced-select || $mode == --advanced-select-ipv6 ]]; then
    inputs="$root/evidence/s04/${mode#--}-inputs.json"
    extra=(advanced-select)
    compare=compare_policy_selector.py
elif [[ $mode == --advanced-wire || $mode == --advanced-regex || $mode == --advanced-report || $mode == --advanced-report-mode ]]; then
    inputs="$root/evidence/s04/${mode#--}-inputs.json"
    extra=(advanced-wire)
    compare=compare_advanced_wire.py
fi
for capture in a b; do
    mkdir "$record/config-$capture"
    timeout 20 unshare --user --map-root-user --net -- bash -ec 'ip link set lo up; exec "$@"' policy-probe \
        "$dotnet" "$record/bin/PolicyLists.dll" "$record/config-$capture" "$outer_ns" "$manifest" \
        "$inputs" "$app_sha" "$common_sha" "${extra[@]}" \
        >"$record/reference-$capture.jsonl" 2>"$record/reference-$capture.stderr"
done
python3 "tools/reference/$compare" "$record" "$inputs"
