#!/usr/bin/env bash
# Development-only S07 transfer capture against the pinned original server.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
runs="$root/.reference/zone-transfer-runs"
mkdir -p "$runs"
record=$(mktemp -d "$runs/run.XXXXXX")
printf 'Private transfer capture directory %s\n' "$record"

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
"$dotnet" build tools/reference/ZoneTransfer/ZoneTransfer.csproj \
    -c Release -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false \
    "-p:PathMap=$root=/_/project" -p:ReferenceBin="$reference" -o "$record/bin" \
    >"$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

outer=$(readlink /proc/self/ns/net)
inputs="$root/evidence/s07/zone-transfer-inputs.json"
ready="$record/first-namespace-ready"
release="$record/release-first-namespace"
trap 'touch "$release"' EXIT
capture_one() {
    local capture=$1
    mkdir "$record/config-$capture"
    CAPTURE_HOLD="$capture" CAPTURE_READY="$ready" CAPTURE_RELEASE="$release" \
    timeout 65 unshare --user --map-root-user --net -- sh -ec '
        ip link set lo up
        "$@"
        if test "$CAPTURE_HOLD" = a; then
            : > "$CAPTURE_READY"
            while test ! -e "$CAPTURE_RELEASE"; do sleep 0.05; done
        fi
    ' zone-transfer "$dotnet" "$record/bin/ZoneTransfer.dll" \
        "$record/config-$capture" "$outer" "$manifest" "$inputs" \
        >"$record/reference-$capture.jsonl" 2>"$record/reference-$capture.stderr"
}
capture_one a &
first_capture=$!
while test ! -e "$ready"; do
    if ! kill -0 "$first_capture" 2>/dev/null; then
        wait "$first_capture"
        exit 1
    fi
    sleep 0.05
done
sleep 2
capture_one b
touch "$release"
wait "$first_capture"
trap - EXIT
python3 -B tools/reference/compare_zone_transfer.py capture "$record"

# The .NET runner must reject a false expected digest before serving a packet.
python3 - "$manifest" "$record/rejected-manifest.json" <<'PYTHON'
import json
from pathlib import Path
import sys

document = json.loads(Path(sys.argv[1]).read_bytes())
document['build_sha256']['DnsServerCore'] = '0' * 64
Path(sys.argv[2]).write_text(json.dumps(document))
PYTHON
mkdir "$record/config-rejection"
if timeout 15 unshare --user --map-root-user --net -- sh -ec '
    ip link set lo up
    exec "$@"
' zone-transfer "$dotnet" "$record/bin/ZoneTransfer.dll" \
    "$record/config-rejection" "$outer" "$record/rejected-manifest.json" "$inputs" \
    >"$record/rejection.stdout" 2>"$record/rejection.stderr"; then
    echo 'transfer reference accepted a wrong expected assembly digest' >&2
    exit 1
fi
rg -q 'transfer reference assembly digest mismatch: DnsServerCore' "$record/rejection.stderr"
printf 'Independent assembly digest rejection passed\n'
