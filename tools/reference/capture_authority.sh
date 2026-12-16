#!/usr/bin/env bash
# Development only. Run tools/reference/bootstrap.sh first in a disposable checkout.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
case "${1:-authority}" in
    authority) project=Authority; compare=compare_authority.py ;;
    zones) project=ZoneLifecycle; compare=compare_zones.py ;;
    decode) project=Decode; compare=compare_decode.py ;;
    *) echo "usage: $0 [authority|zones|decode]" >&2; exit 2 ;;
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
"$dotnet" build "tools/reference/$project/$project.csproj" -c Release -p:RestoreLockedMode=true \
    -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" \
    -o "$record/bin" >"$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

outer=$(readlink /proc/self/ns/net)
for capture in a b; do
    mkdir "$record/config-$capture"
    timeout 65 unshare --user --map-root-user --net -- sh -ec '
        ip link set lo up
        exec "$@"
    ' authority "$dotnet" "$record/bin/$project.dll" "$record/config-$capture" "$outer" \
        "$manifest" "$root/evidence/s04/core-wire-reference.json" \
        >"$record/reference-$capture.jsonl" 2>"$record/reference-$capture.stderr"
done
python3 -B "tools/reference/$compare" capture "$record"
