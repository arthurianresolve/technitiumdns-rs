#!/usr/bin/env bash
# S05-ECS-001: original explicit 0.0.0.0/8 ECS, two isolated .NET processes.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD

mapfile -t sources < <(PYTHONPATH=tools/reference python3 -B - <<'PY'
from compare_resolver_ecs_explicit_zero_net import SOURCES
print(*SOURCES, sep='\n')
PY
)
git ls-files --error-unmatch -- "${sources[@]}" >/dev/null
git diff --quiet HEAD -- "${sources[@]}"
source_commit=$(git rev-parse HEAD)

test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7
export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export DOTNET_GENERATE_ASPNET_CERTIFICATE=false DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405

mkdir -p .reference/resolver-ecs-explicit-zero-net-runs
record=$(mktemp -d "$root/.reference/resolver-ecs-explicit-zero-net-runs/run.XXXXXX")
printf 'original explicit 0NET capture directory: %s\n' "$record"

"$dotnet" build tools/reference/ResolverReply/ResolverReply.csproj -c Release \
    -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false \
    "-p:PathMap=$root=/_/project" \
    "-p:ReferenceBin=$root/.reference/DnsServer/DnsServerCore/bin/Release" \
    -o "$record/bin" >"$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"
test "$(git rev-parse HEAD)" = "$source_commit"
git diff --quiet HEAD -- "${sources[@]}"

python3 -B - "$record" "$source_commit" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, 'tools/reference')
from compare_resolver_ecs_explicit_zero_net import SOURCES

record, commit = Path(sys.argv[1]), sys.argv[2]
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

build = {'source_commit': commit,
         'source_sha256': {source: sha(source) for source in SOURCES},
         'runner_dll_sha256': sha(record / 'bin/ResolverReply.dll'),
         'dotnet_sdk': '10.0.405',
         'technitium_library_commit': 'e977ca5c56e0eda080b17fcd6eb4291c108be7db',
         'dns_server_commit': '9c16176002f17d88a255180d2668169411dc39e7'}
(record / 'source-provenance.json').write_text(json.dumps(build, indent=2) + '\n')
PY
runner_sha=$(sha256sum "$record/bin/ResolverReply.dll" | cut -d' ' -f1)

outer=$(readlink /proc/self/ns/net)
manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
core="$root/evidence/s04/core-wire-reference.json"
inputs="$root/evidence/s05/resolver-ecs-explicit-zero-net-inputs.json"
for pass in a b; do
    mkdir "$record/config-$pass"
    timeout 24 unshare --user --map-root-user --net -- sh -ec \
        'ip link set lo up; exec "$@"' resolver-ecs-explicit-zero-net \
        "$dotnet" "$record/bin/ResolverReply.dll" "$outer" "$manifest" "$core" \
        "$inputs" "$record/config-$pass" --ecs-cap-wire \
        >"$record/reference-$pass.jsonl" 2>"$record/reference-$pass.stderr"
    test "$(git rev-parse HEAD)" = "$source_commit"
    git diff --quiet HEAD -- "${sources[@]}"
    test "$(sha256sum "$record/bin/ResolverReply.dll" | cut -d' ' -f1)" = "$runner_sha"
done

python3 -B tools/reference/compare_resolver_ecs_explicit_zero_net.py "$record"
sha256sum "$record/comparison.json"
