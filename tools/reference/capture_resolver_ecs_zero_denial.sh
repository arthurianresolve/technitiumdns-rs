#!/usr/bin/env bash
# Development-only pinned original-server Q027 TTL-zero ECS denial capture.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
source_commit=$(git rev-parse HEAD)
mkdir -p .reference/resolver-ecs-zero-denial-runs
record=$(mktemp -d .reference/resolver-ecs-zero-denial-runs/run.XXXXXX)
printf 'Original zero-denial run: %s\n' "$record"
mkdir -p "$record/source"
git archive "$source_commit" tools/reference/ResolverReply | tar -xf - -C "$record/source"
cp tools/reference/ResolverReply/Program.cs "$record/source/tools/reference/ResolverReply/Program.cs"
cp tools/reference/ResolverReply/ResolverEcsZeroDenial.cs "$record/source/tools/reference/ResolverReply/ResolverEcsZeroDenial.cs"

export DOTNET_ROOT="$PWD/.reference/dotnet" DOTNET_CLI_HOME="$PWD/.reference/cli"
export NUGET_PACKAGES="$PWD/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7

"$dotnet" build "$record/source/tools/reference/ResolverReply/ResolverReply.csproj" \
  -c Release -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false \
  "-p:PathMap=$PWD=/_/project" \
  -p:ReferenceBin="$PWD/.reference/DnsServer/DnsServerCore/bin/Release" \
  -o "$record/bin" > "$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

python3 -B - "$record" "$source_commit" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

folder, commit = Path(sys.argv[1]), sys.argv[2]
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

source = folder / 'source/tools/reference/ResolverReply'
archive = {str(path.relative_to(folder / 'source')): sha(path)
           for path in source.iterdir() if path.is_file()}
overlays = ('tools/reference/ResolverReply/Program.cs',
            'tools/reference/ResolverReply/ResolverEcsZeroDenial.cs')
for path, digest in archive.items():
    if path in overlays:
        if sha(path) != digest:
            raise ValueError(f'zero-denial source overlay changed: {path}')
        continue
    blob = subprocess.check_output(['git', 'show', f'{commit}:{path}'])
    if hashlib.sha256(blob).hexdigest() != digest:
        raise ValueError(f'zero-denial archived source changed: {path}')
inputs = ('evidence/s05/resolver-ecs-zero-denial-inputs.json',
          'evidence/s00/review-2026-12-15/reproduction.json',
          'evidence/s04/core-wire-reference.json')
helpers = ('tools/reference/capture_resolver_ecs_zero_denial.sh',
           'tools/reference/compare_resolver_ecs_zero_denial.py',
           'tools/reference/compare_policy_lists.py',
           'tools/reference/compare_resolver_ecs_wire.py',
           'tools/reference/policy_report_wire.py')
record = {'source_commit': commit, 'runner_source_sha256': archive,
          'overlays': list(overlays), 'inputs_sha256': {path: sha(path) for path in inputs},
          'helpers_sha256': {path: sha(path) for path in helpers},
          'runner_dll_sha256': sha(folder / 'bin/ResolverReply.dll'),
          'dotnet_sdk': '10.0.405',
          'technitium_library_commit': 'e977ca5c56e0eda080b17fcd6eb4291c108be7db',
          'dns_server_commit': '9c16176002f17d88a255180d2668169411dc39e7'}
(folder / 'provenance.json').write_text(json.dumps(record, indent=2) + '\n')
PY

parent_netns=$(readlink /proc/self/ns/net)
manifest="$PWD/evidence/s00/review-2026-12-15/reproduction.json"
common="$PWD/evidence/s04/core-wire-reference.json"
inputs="$PWD/evidence/s05/resolver-ecs-zero-denial-inputs.json"
python3 -B - "$manifest" "$record/poisoned-manifest.json" <<'PY'
import json
from pathlib import Path
import sys
document = json.loads(Path(sys.argv[1]).read_text())
document['build_sha256']['DnsServerCore'] = '0' * 64
Path(sys.argv[2]).write_text(json.dumps(document) + '\n')
PY
ulimit -c 0
if timeout 15 unshare --user --map-root-user --net -- sh -ec '
  test "$(ip -o link show | wc -l)" -eq 1
  test -z "$(ip -4 route show)"
  test -z "$(ip -6 route show)"
  ip link set lo up
  exec "$@"
' zero-denial "$dotnet" "$record/bin/ResolverReply.dll" \
  "$parent_netns" "$record/poisoned-manifest.json" "$common" "$inputs" \
  "$record/config-poisoned" --ecs-zero-denial > "$record/poisoned.stdout" \
  2> "$record/poisoned.stderr"; then
  echo 'Altered assembly digest unexpectedly accepted' >&2
  exit 1
fi
rg -q 'Reference assembly digest mismatch: DnsServerCore' "$record/poisoned.stderr"
test ! -s "$record/poisoned.stdout"
for capture in a b; do
  mkdir -p "$record/config-$capture"
  timeout 45 unshare --user --map-root-user --net -- sh -ec '
    test "$(ip -o link show | wc -l)" -eq 1
    test -z "$(ip -4 route show)"
    test -z "$(ip -6 route show)"
    ip link set lo up
    exec "$@"
  ' zero-denial "$dotnet" "$record/bin/ResolverReply.dll" \
    "$parent_netns" "$manifest" "$common" "$inputs" \
    "$record/config-$capture" --ecs-zero-denial > "$record/reference-$capture.jsonl" \
    2> "$record/reference-$capture.stderr"
  test "$(git rev-parse HEAD)" = "$source_commit"
done
python3 -B tools/reference/compare_resolver_ecs_zero_denial.py "$record" "$inputs"
