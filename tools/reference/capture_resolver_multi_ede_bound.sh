#!/usr/bin/env bash
# Pinned original concurrent TCP forwarders with oversized EDE, two processes.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
mapfile -t sources < <(PYTHONPATH=tools/reference python3 -B - <<'PY'
from compare_resolver_multi_ede_bound import SOURCES
print(*SOURCES, sep='\n')
PY
)
git ls-files --error-unmatch -- "${sources[@]}" >/dev/null
test -z "$(git status --porcelain -- "${sources[@]}")"
source_commit=$(git rev-parse HEAD)

mkdir -p .reference/resolver-multi-ede-bound-runs
record=$(mktemp -d .reference/resolver-multi-ede-bound-runs/run.XXXXXX)
printf 'Original multi-EDE run directory: %s\n' "$record"
export DOTNET_ROOT="$PWD/.reference/dotnet" DOTNET_CLI_HOME="$PWD/.reference/cli"
export NUGET_PACKAGES="$PWD/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7
git -C .reference/DnsServer diff --exit-code HEAD -- Apps/AdvancedForwardingApp DnsServerCore.ApplicationCommon

reference="$PWD/.reference/DnsServer/DnsServerCore/bin/Release"
options=(-c Release -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false \
  "-p:PathMap=$PWD=/_/project")
"$dotnet" build .reference/DnsServer/Apps/AdvancedForwardingApp/AdvancedForwardingApp.csproj \
  "${options[@]}" -o "$record/app" > "$record/app-build.log" 2>&1
cp "$reference/DnsServerCore.ApplicationCommon.dll" "$record/app/"
"$dotnet" build tools/reference/ResolverMultiEdeBound/ResolverMultiEdeBound.csproj \
  "${options[@]}" -p:IncludeSourceRevisionInInformationalVersion=false \
  -p:ReferenceBin="$reference" -p:AppBin="$PWD/$record/app" \
  -o "$record/bin" > "$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

python3 -B - "$record" "$source_commit" "${sources[@]}" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

folder, commit, *sources = sys.argv[1:]
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
digests = {name: sha(name) for name in sources}
for path, digest in digests.items():
    blob = subprocess.check_output(['git', 'show', f'{commit}:{path}'])
    if hashlib.sha256(blob).hexdigest() != digest:
        raise ValueError(f'multi-EDE source changed: {path}')
app_sha = sha(Path(folder) / 'app/AdvancedForwardingApp.dll')
reference = json.loads(Path('evidence/s04/forwarding-reference.json').read_bytes())
expected = next(item['sha256'] for item in reference['provenance']['assemblies']
                if item['identity'].startswith('AdvancedForwardingApp, '))
if app_sha != expected:
    raise ValueError('pinned Advanced Forwarding app digest changed')
build = {'source_commit': commit, 'source_sha256': digests,
         'runner_dll_sha256': sha(Path(folder) / 'bin/ResolverMultiEdeBound.dll'),
         'app_dll_sha256': app_sha, 'dotnet_sdk': '10.0.405',
         'technitium_library_commit': 'e977ca5c56e0eda080b17fcd6eb4291c108be7db',
         'dns_server_commit': '9c16176002f17d88a255180d2668169411dc39e7'}
(Path(folder) / 'provenance.json').write_text(json.dumps(build, indent=2) + '\n')
PY

parent_netns=$(readlink /proc/self/ns/net)
manifest="$PWD/evidence/s00/review-2026-12-15/reproduction.json"
common="$PWD/evidence/s04/core-wire-reference.json"
forwarding="$PWD/evidence/s04/forwarding-reference.json"
inputs="$PWD/evidence/s05/resolver-multi-ede-bound-inputs.json"
for capture in a b; do
  git fetch origin --quiet
  git merge-base --is-ancestor origin/dev HEAD
  test "$(git rev-parse HEAD)" = "$source_commit"
  test -z "$(git status --porcelain -- "${sources[@]}")"
  mkdir -p "$record/config-$capture"
  timeout 25 unshare --user --map-root-user --net -- sh -ec '
    test "$(ip -o link show | wc -l)" -eq 1
    test -z "$(ip -4 route show)"
    test -z "$(ip -6 route show)"
    ip link set lo up
    exec "$@"
  ' multi-ede "$dotnet" "$record/bin/ResolverMultiEdeBound.dll" \
    "$parent_netns" "$manifest" "$common" "$forwarding" "$inputs" "$record/config-$capture" \
    > "$record/reference-$capture.jsonl" 2> "$record/reference-$capture.stderr"
  test "$(sha256sum "$record/bin/ResolverMultiEdeBound.dll" | cut -d' ' -f1)" = \
    "$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["runner_dll_sha256"])' "$record/provenance.json")"
done
python3 -B tools/reference/compare_resolver_multi_ede_bound.py "$record" "$inputs"
