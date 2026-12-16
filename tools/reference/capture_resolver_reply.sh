#!/usr/bin/env bash
# Capture the original server's client reply path or live stale refresh behavior.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
test "$#" -le 1
case "${1:-}" in
    '') fixture=resolver-reply; comparator=compare_resolver_reply; mode=() ;;
    --stale) fixture=resolver-stale; comparator=compare_resolver_stale; mode=(--stale) ;;
    --admission) fixture=resolver-admission; comparator=compare_resolver_admission; mode=(--sharing) ;;
    --prefetch) fixture=resolver-prefetch; comparator=compare_resolver_prefetch; mode=(--sharing) ;;
    --sharing) fixture=resolver-sharing; comparator=compare_resolver_sharing; mode=(--sharing) ;;
    --disconnect) fixture=resolver-disconnect; comparator=compare_resolver_disconnect; mode=(--disconnect) ;;
    *) printf 'Usage: %s [--admission|--stale|--prefetch|--sharing|--disconnect]\n' "$0" >&2; exit 2 ;;
esac
mkdir -p ".reference/$fixture-runs"
record=$(mktemp -d "$root/.reference/$fixture-runs/run.XXXXXX")
printf 'Recursive reply capture directory %s\n' "$record"

export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7

"$dotnet" build tools/reference/ResolverReply/ResolverReply.csproj -c Release -p:RestoreLockedMode=true \
    -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project" \
    -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" \
    -o "$record/bin" > "$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
core="$root/evidence/s04/core-wire-reference.json"
inputs="$root/evidence/s05/$fixture-inputs.json"
outer_ns=$(readlink /proc/self/ns/net)
namespace=(unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; exec "$@"' resolver-reply)
if [[ ${TDNS_REFERENCE_SUDO:-0} == 1 ]]; then
    namespace=(sudo unshare --net -- sh -ec '
        ip link set lo up
        uid=$1 gid=$2
        shift 2
        exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs "$@"
    ' resolver-reply "$(id -u)" "$(id -g)")
fi
runtime=("$dotnet")
if [[ ${1:-} == --admission ]]; then
    runtime=(env DOTNET_PROCESSOR_COUNT=1 "$dotnet")
fi
for capture in a b; do
    mkdir "$record/config-$capture"
    if timeout 24 "${namespace[@]}" \
        "${runtime[@]}" "$record/bin/ResolverReply.dll" "$outer_ns" "$manifest" "$core" "$inputs" "$record/config-$capture" "${mode[@]}" \
        > "$record/reference-$capture.jsonl" 2> "$record/reference-$capture.stderr"; then
        continue
    else
        status=$?
        tail -n 25 "$record/reference-$capture.stderr" >&2
        exit "$status"
    fi
done
python3 "tools/reference/$comparator.py" "$record" "$inputs"
