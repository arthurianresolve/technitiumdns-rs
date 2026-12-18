#!/usr/bin/env bash
# S05-ECS-001: paired original inferred ECS from a benchmarking-range socket.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD

sources=(
    tools/reference/capture_resolver_ecs_benchmark_distinct.sh
    tools/reference/compare_resolver_ecs_benchmark_distinct.py
    tools/reference/ResolverEcsBenchmarkDistinct/ResolverEcsBenchmarkDistinct.csproj
    tools/reference/ResolverEcsBenchmarkDistinct/Program.cs
    tools/reference/compare_resolver_ecs_private.py
    tools/reference/compare_resolver_ecs_wire.py
    tools/reference/compare_policy_lists.py
    tools/reference/policy_report_wire.py
    evidence/s05/resolver-ecs-benchmark-distinct-inputs.json
    evidence/s00/review-2026-12-15/reproduction.json
    evidence/s04/core-wire-reference.json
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

mkdir -p .reference/resolver-ecs-benchmark-distinct-runs
record=$(mktemp -d "$root/.reference/resolver-ecs-benchmark-distinct-runs/run.XXXXXX")
printf 'original benchmark distinct-answer run: %s\n' "$record"
"$dotnet" build tools/reference/ResolverEcsBenchmarkDistinct/ResolverEcsBenchmarkDistinct.csproj -c Release \
    -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false \
    "-p:PathMap=$root=/_/project" \
    "-p:ReferenceBin=$root/.reference/DnsServer/DnsServerCore/bin/Release" \
    -o "$record/bin" >"$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"
test "$(git rev-parse HEAD)" = "$source_commit"
git diff --quiet HEAD -- "${sources[@]}"
runner_sha=$(sha256sum "$record/bin/ResolverEcsBenchmarkDistinct.dll" | cut -d' ' -f1)

python3 -B - "$record" "$source_commit" "$runner_sha" "${sources[@]}" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

record, commit, runner, *sources = sys.argv[1:]
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
build = {'source_commit': commit,
         'source_sha256': {source: sha(source) for source in sources},
         'runner_dll_sha256': runner,
         'input_sha256': sha('evidence/s05/resolver-ecs-benchmark-distinct-inputs.json'),
         'dotnet_sdk': '10.0.405',
         'technitium_library_commit': 'e977ca5c56e0eda080b17fcd6eb4291c108be7db',
         'dns_server_commit': '9c16176002f17d88a255180d2668169411dc39e7'}
(Path(record) / 'source-provenance.json').write_text(json.dumps(build, indent=2) + '\n')
PY

outer=$(readlink /proc/self/ns/net)
manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
core="$root/evidence/s04/core-wire-reference.json"
inputs="$root/evidence/s05/resolver-ecs-benchmark-distinct-inputs.json"
for pass in a b; do
    mkdir -p "$record/$pass/config"
    timeout 30 unshare --user --map-root-user --net -- sh -ec \
        'ip link set lo up; ip address add 198.18.0.31/32 dev lo; ip address add 198.18.0.32/32 dev lo; ip address add 198.19.0.33/32 dev lo; exec "$@"' resolver-ecs-benchmark-distinct \
        "$dotnet" "$record/bin/ResolverEcsBenchmarkDistinct.dll" "$outer" "$manifest" \
        "$core" "$inputs" "$record/$pass/config" \
        >"$record/$pass/reference.jsonl" 2>"$record/$pass/reference.stderr"
    test "$(git rev-parse HEAD)" = "$source_commit"
    git diff --quiet HEAD -- "${sources[@]}"
    test "$(sha256sum "$record/bin/ResolverEcsBenchmarkDistinct.dll" | cut -d' ' -f1)" = "$runner_sha"
done

python3 -B tools/reference/compare_resolver_ecs_benchmark_distinct.py "$record"
sha256sum "$record/comparison.json"
