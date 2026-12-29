#!/usr/bin/env bash
# Development only. Run tools/reference/bootstrap.sh first in a disposable checkout.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
case "${1:-authority}" in
    authority) project=Authority; compare=compare_authority.py ;;
    zones) project=ZoneLifecycle; compare=compare_zones.py ;;
    decode) project=Decode; compare=compare_decode.py ;;
    routes) project=NativeRoutes; compare=compare_native_routes.py ;;
    referral) project=Referral; compare=compare_referral.py ;;
    admission) project=NativeAdmission; export DOTNET_PROCESSOR_COUNT=1; compare=compare_native_admission.py ;;
    *) echo "usage: $0 [authority|zones|decode|routes|admission|referral]" >&2; exit 2 ;;
esac
runs="$root/.reference/${1:-authority}-runs"
mkdir -p "$runs"
record=$(mktemp -d "$runs/run.XXXXXX")
printf 'Private S06 capture directory %s\n' "$record"

export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
python3 - "$manifest" <<'PYTHON'
import json
from pathlib import Path
import subprocess
import sys

sources = json.loads(Path(sys.argv[1]).read_bytes())['source']
if json.loads(Path('.reference/evidence/sources.json').read_bytes()) != sources:
    raise SystemExit('S00 source manifest mismatch')
for name in ('TechnitiumLibrary', 'DnsServer'):
    git = ['git', '-C', '.reference/' + name]
    if subprocess.check_output(git + ['rev-parse', 'HEAD'], text=True).strip() != sources[name]['commit']:
        raise SystemExit('wrong pinned checkout for ' + name)
    subprocess.run(git + ['diff', '--quiet', 'HEAD', '--'], check=True)
PYTHON
reference="$root/.reference/DnsServer/DnsServerCore/bin/Release"
pins="$root/evidence/s04/core-wire-reference.json"
options=(-c Release -p:RestoreLockedMode=true)
if [[ $project == NativeRoutes ]]; then
    pins="$root/evidence/s04/forwarding-reference.json"
    options+=(-p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project")
    "$dotnet" build .reference/DnsServer/Apps/AdvancedForwardingApp/AdvancedForwardingApp.csproj \
        "${options[@]}" -o "$record/app" >"$record/app-build.log" 2>&1
    cp "$reference/DnsServerCore.ApplicationCommon.dll" "$record/app/"
    options+=("-p:AppBin=$record/app")
fi
"$dotnet" build "tools/reference/$project/$project.csproj" "${options[@]}" \
    -p:ReferenceBin="$reference" -o "$record/bin" >"$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

outer=$(readlink /proc/self/ns/net)
for capture in a b; do
    mkdir "$record/config-$capture"
    if [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]; then
        # The hosted runner can restrict unprivileged user namespaces.
        # Only loopback setup runs as root. The fixture runs as the checkout owner.
        isolate=(sudo -n unshare --net -- sh -ec '
            ip link set lo up
            # The synthetic referral child binds 127.0.0.19:53 after dropping privileges.
            if [ "$3" = referral ]; then
                sysctl -qw net.ipv4.ip_unprivileged_port_start=53
            fi
            uid=$1 gid=$2
            shift 3
            exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs "$@"
        ' authority "$(id -u)" "$(id -g)" "${1:-authority}" env "HOME=$HOME" "DOTNET_ROOT=$DOTNET_ROOT"
            "DOTNET_CLI_HOME=$DOTNET_CLI_HOME" DOTNET_CLI_TELEMETRY_OPTOUT=1)
        # sudo clears the single-processor setting used to size the admission queue.
        if [[ $project == NativeAdmission ]]; then
            isolate+=(DOTNET_PROCESSOR_COUNT=1)
        fi
    else
        isolate=(unshare --user --map-root-user --net -- sh -ec '
            ip link set lo up
            exec "$@"
        ' authority)
    fi
    timeout 65 "${isolate[@]}" "$dotnet" "$record/bin/$project.dll" "$record/config-$capture" "$outer" \
        "$manifest" "$pins" \
        >"$record/reference-$capture.jsonl" 2>"$record/reference-$capture.stderr"
done
python3 -B "tools/reference/$compare" capture "$record"
