#!/usr/bin/env bash
# Q043. Pinned reference signed ECS capture. The trial processes only use loopback.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
if [[ $# != 1 && ( $# != 2 || ${2-} != --zero-cap ) ]]; then
    echo "usage: $0 CAPTURE_DIRECTORY [--zero-cap]" >&2
    exit 2
fi
profiles=('overlap narrow' 'overlap broad' 'exact none')
if [[ ${2-} == --zero-cap ]]; then
    profiles=('zero-cap none')
fi
mkdir -p "$1"
run=$(mktemp -d "$(realpath -e "$1")/signed-scopes.XXXXXX")
printf 'Capture directory: %s\n' "$run" >&2
test -z "$(git status --porcelain -- tools/reference)"
revision=$(git rev-parse HEAD)
export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages" DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
python="${REFERENCE_PYTHON:-python3}"
"$dotnet" build tools/reference/ResolverValidation/ResolverValidation.csproj -c Release \
    -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project" \
    "-p:ReferenceBin=$root/.reference/DnsServer/DnsServerCore/bin/Release" -o "$run/bin" >"$run/build.log" 2>&1
runner="$run/bin/ResolverValidation.dll"
runner_digest=$(sha256sum "$runner" | cut -d' ' -f1)
export TDNS_STALE_PARENT_NETNS TMPDIR="$run"
TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
captures=()
for transport in dot doh; do
    for family in 4 6; do
        for profile in "${profiles[@]}"; do
            read -r schedule order <<< "$profile"
            args=(--transport "$transport" --family "$family" --schedule "$schedule")
            if [[ $order != none ]]; then args+=(--first "$order"); fi
            for repeat in a b; do
                file="$run/$transport-$family-$schedule-$order-$repeat.json"
                unshare --user --map-root-user --net -- "$python" -B tools/reference/capture_original_signed_ecs.py \
                    --dotnet "$dotnet" --runner "$run/bin" "${args[@]}" >"$file" 2>"$file.log"
                captures+=("$file")
            done
        done
    done
done
test "$(git rev-parse HEAD)" = "$revision"
test -z "$(git status --porcelain -- tools/reference)"
test "$(sha256sum "$runner" | cut -d' ' -f1)" = "$runner_digest"
"$python" -B - "$revision" "$runner_digest" "${2-}" "${captures[@]}" <<'PY'
import hashlib
import dns
import h2
import json
from pathlib import Path
import subprocess
import sys

revision, runner, selection, *paths = sys.argv[1:]
tools = subprocess.check_output(['git', 'rev-parse', f'{revision}:tools/reference'], text=True).strip()
reference = Path('evidence/s05/resolver-validation-ecs-reference.json').read_bytes()
record = dict(case='S05-ECS-001', source_commit=revision, tools_tree=tools, dotnet='10.0.405',
              dnspython=dns.__version__, h2=h2.__version__,
              runner_sha256=runner, assembly_reference_sha256=hashlib.sha256(reference).hexdigest(),
              trials=[json.loads(Path(path).read_bytes()) for path in paths])
if selection == '--zero-cap':
    record['schedule_set'] = 'zero-cap'
print(json.dumps(record, separators=(',', ':')))
PY
