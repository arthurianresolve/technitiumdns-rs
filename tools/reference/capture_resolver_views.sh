#!/usr/bin/env bash
# Capture concurrent view routing through the pinned app and original server.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
test "$#" -le 1
case "${1:-}" in
    '') fixture=resolver-views; comparator=compare_resolver_views; mode=() ;;
    --admission) fixture=resolver-view-admission; comparator=compare_resolver_view_admission; mode=(--admission) ;;
    --admission-reverse) fixture=resolver-view-admission-reverse; comparator=compare_resolver_view_admission; mode=(--admission) ;;
    --ecs-joint) fixture=resolver-ecs-joint; comparator=compare_resolver_ecs_joint; mode=(--ecs-joint) ;;
    --multi-target) fixture=resolver-multi-target; comparator=compare_resolver_multi_target; mode=(--multi-target) ;;
    --multi-ecs-unsolicited) fixture=resolver-ecs-unsolicited-multi; comparator=compare_resolver_ecs_unsolicited_multi; mode=(--multi-ecs-unsolicited) ;;
    --multi-ecs-unsolicited-all-invalid) fixture=resolver-ecs-unsolicited-multi-all-invalid; comparator=compare_resolver_ecs_unsolicited_multi; mode=(--multi-ecs-unsolicited) ;;
    --multi-ecs-mixed-io) fixture=resolver-ecs-unsolicited-mixed-io; comparator=compare_resolver_ecs_mixed_io; mode=(--multi-ecs-mixed-io) ;;
    --multi-cap) fixture=resolver-multi-cap; comparator=compare_resolver_multi_cap; mode=(--multi-cap) ;;
    --multi-stale) fixture=resolver-multi-stale; comparator=compare_resolver_multi_stale; mode=(--multi-stale) ;;
    --multi-stale-failure) fixture=resolver-multi-stale-failure; comparator=compare_resolver_multi_stale_failure; mode=(--multi-stale-failure) ;;
    --multi-stale-negative) fixture=resolver-multi-stale-negative; comparator=compare_resolver_multi_stale_negative; mode=(--multi-stale-negative) ;;
    --multi-stale-views) fixture=resolver-multi-stale-views; comparator=compare_resolver_multi_stale_views; mode=(--multi-stale-views) ;;
    --multi-stale-disconnect) fixture=resolver-multi-stale-disconnect; comparator=compare_resolver_multi_stale_disconnect; mode=(--multi-stale-disconnect) ;;
    --multi-stale-joined-disconnect) fixture=resolver-multi-stale-joined-disconnect; comparator=compare_resolver_multi_stale_joined_disconnect; mode=(--multi-stale-joined-disconnect) ;;
    --mixed-case) fixture=resolver-mixed-case; comparator=compare_resolver_multi_target_sharing; mode=(--multi-target-sharing) ;;
    --multi-target-sharing) fixture=resolver-multi-target-sharing; comparator=compare_resolver_multi_target_sharing; mode=(--multi-target-sharing) ;;
    --multi-target-edns-sharing) fixture=resolver-multi-target-edns-sharing; comparator=compare_resolver_multi_target_edns_sharing; mode=(--multi-target-edns-sharing) ;;
    --multi-target-option-sharing) fixture=resolver-multi-target-option-sharing; comparator=compare_resolver_multi_target_option_sharing; mode=(--multi-target-option-sharing) ;;
    --doh-forwarding) fixture=resolver-doh-forwarding; comparator=compare_resolver_doh_forwarding; mode=(--doh-forwarding) ;;
    --doh-hostname) fixture=resolver-doh-hostname; comparator=compare_resolver_doh_hostname; mode=(--doh-forwarding) ;;
    --doq-views) fixture=resolver-doq-views; comparator=compare_resolver_pressure_reuse; mode=(--doq-views) ;;
    --dot-forwarding) fixture=resolver-dot-forwarding; comparator=compare_resolver_dot_forwarding; mode=(--dot-forwarding) ;;
    *) printf 'Usage: %s [--admission|--admission-reverse|--ecs-joint|--multi-target|--multi-ecs-unsolicited|--multi-ecs-unsolicited-all-invalid|--multi-ecs-mixed-io|--multi-cap|--multi-stale|--multi-stale-failure|--multi-stale-negative|--multi-stale-views|--multi-stale-disconnect|--multi-stale-joined-disconnect|--mixed-case|--multi-target-sharing|--multi-target-edns-sharing|--multi-target-option-sharing|--doh-forwarding|--doh-hostname|--dot-forwarding|--doq-views]\n' "$0" >&2; exit 2 ;;
esac
if [[ ${1:-} == --doq-views ]]; then source "$root/tools/reference/msquic_env.sh"; fi
mkdir -p ".reference/$fixture-runs"
record=$(mktemp -d "$root/.reference/$fixture-runs/run.XXXXXX")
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
if [[ -n ${REFERENCE_FORWARDING_APP_DIR:-} ]]; then
    mkdir "$record/app"
    cp "$REFERENCE_FORWARDING_APP_DIR/AdvancedForwardingApp.dll" "$record/app/"
else
    "$dotnet" build .reference/DnsServer/Apps/AdvancedForwardingApp/AdvancedForwardingApp.csproj \
        "${options[@]}" -o "$record/app" >"$record/app-build.log" 2>&1
fi
cp "$reference/DnsServerCore.ApplicationCommon.dll" "$record/app/"
"$dotnet" build tools/reference/ResolverViews/ResolverViews.csproj "${options[@]}" \
    -p:ReferenceBin="$reference" -p:AppBin="$record/app" -o "$record/bin" >"$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"
app_sha=$(sha256sum "$record/app/AdvancedForwardingApp.dll" | cut -d ' ' -f1)
expected_app=$(python3 -c 'import json; d=json.load(open("evidence/s04/forwarding-reference.json")); print(next(a["sha256"] for a in d["provenance"]["assemblies"] if a["identity"].startswith("AdvancedForwardingApp, ")) )')
test "$app_sha" = "$expected_app"

manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
common="$root/evidence/s04/core-wire-reference.json"
inputs="$root/evidence/s05/$fixture-inputs.json"
outer_ns=$(readlink /proc/self/ns/net)
if [[ ${1:-} == --doh-forwarding || ${1:-} == --doh-hostname || ${1:-} == --dot-forwarding || ${1:-} == --doq-views ]]; then
    trap 'rm -f -- "$record/local.key" "$record"/*-*/config/server.pfx' EXIT
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -addext basicConstraints=critical,CA:FALSE \
        -addext extendedKeyUsage=serverAuth -keyout "$record/local.key" -out "$record/local.crt" \
        >"$record/cert.log" 2>&1
    export SSL_CERT_FILE="$record/local.crt"
    mkdir "$record/trust"
    export SSL_CERT_DIR="$record/trust"
fi
runner=("$dotnet")
if [[ ${1:-} == --admission || ${1:-} == --admission-reverse ]]; then
    cpu=$(awk '/Cpus_allowed_list:/ {split($2, cores, /[,-]/); print cores[1]}' /proc/self/status)
    test -n "$cpu"
    runner=(taskset -c "$cpu" "$dotnet")
    count=1
else
    if [[ ${1:-} == --doq-views || ${1:-} == --multi-ecs-unsolicited || ${1:-} == --multi-ecs-unsolicited-all-invalid || ${1:-} == --multi-ecs-mixed-io ]]; then
        count=1
    else
        count=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["trials"]))' "$inputs")
    fi
fi
for capture in a b; do
    for ((index=0; index<count; index++)); do
        trial="$record/$capture-$index"
        mkdir -p "$trial/config"
        if [[ ${1:-} == --doh-forwarding || ${1:-} == --doh-hostname || ${1:-} == --dot-forwarding || ${1:-} == --doq-views ]]; then
            openssl pkcs12 -export -in "$record/local.crt" -inkey "$record/local.key" \
                -out "$trial/config/server.pfx" -passout pass:disposable
        fi
        timeout 20 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; exec "$@"' resolver-views \
            "${runner[@]}" "$record/bin/ResolverViews.dll" "$outer_ns" "$manifest" "$common" "$inputs" \
            "$index" "$app_sha" "$trial/config" "${mode[@]}" >"$trial/reference.jsonl" 2>"$trial/reference.stderr"
    done
done
python3 "tools/reference/$comparator.py" "$record" "$inputs"
if [[ ${1:-} == --dot-forwarding ]]; then
    python3 tools/reference/compare_resolver_dot_sni.py "$record" "$inputs"
fi
