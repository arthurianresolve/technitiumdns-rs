#!/usr/bin/env bash
# Pinned original changed CNAME scope under a stale ECS A; development only.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD || {
  printf 'Local dev does not contain current origin/dev; reconcile before capture\n' >&2
  exit 2
}
mkdir -p .reference/resolver-stale-cname-scope-runs
record=$(mktemp -d "$root/.reference/resolver-stale-cname-scope-runs/run.XXXXXX")
printf 'Original stale CNAME scope probe directory: %s\n' "$record"
report_failure() {
  local status=$?
  printf 'Stale CNAME scope probe failed (exit %s); raw files remain at %s\n' "$status" "$record" >&2
  for log in "$record/build.log" "$record"/*/reference.stderr; do
    if test -f "$log"; then tail -n 50 "$log" >&2; fi
  done
  exit "$status"
}
trap report_failure ERR

export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7
"$dotnet" build tools/reference/ResolverStaleCnameScope/ResolverStaleCnameScope.csproj -c Release -p:RestoreLockedMode=true \
  -p:Deterministic=true -p:EnableSourceLink=false -p:IncludeSourceRevisionInInformationalVersion=false \
  "-p:PathMap=$root=/_/project" \
  -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" \
  -o "$record/bin" > "$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
common="$root/evidence/s04/core-wire-reference.json"
inputs="$root/evidence/s05/resolver-stale-cname-scope-inputs.json"
source_paths=(
  tools/reference/ResolverStaleCnameScope/ResolverStaleCnameScope.csproj
  tools/reference/ResolverStaleCnameScope/Program.cs
  tools/reference/ResolverStaleCnameScope/ResolverStaleCnameScope.cs
  tools/reference/capture_resolver_stale_cname_scope.sh
  tools/reference/compare_resolver_stale_cname_scope.py
  tools/reference/compare_policy_lists.py
  tools/reference/compare_resolver_ecs_wire.py
  tools/reference/policy_report_wire.py
  evidence/s05/resolver-stale-cname-scope-inputs.json
  evidence/s00/review-2026-12-15/reproduction.json
  evidence/s04/core-wire-reference.json
)
python3 - "$record" "$inputs" "$dotnet" "${source_paths[@]}" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

record, inputs, dotnet, *paths = sys.argv[1:]
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

status = subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], text=True)
if status.strip():
    raise SystemExit('Stale CNAME scope sources must be committed before capture: ' + status)
build = {
    'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
    'source_committed': True,
    'source_sha256': {path: sha(path) for path in paths},
    'input_sha256': sha(inputs),
    'runner_dll_sha256': sha(Path(record) / 'bin/ResolverStaleCnameScope.dll'),
    'dotnet_sdk': subprocess.check_output([dotnet, '--version'], text=True).strip(),
    'technitium_library_commit': subprocess.check_output(
        ['git', '-C', '.reference/TechnitiumLibrary', 'rev-parse', 'HEAD'], text=True).strip(),
    'dns_server_commit': subprocess.check_output(
        ['git', '-C', '.reference/DnsServer', 'rev-parse', 'HEAD'], text=True).strip(),
}
(Path(record) / 'provenance.json').write_text(json.dumps(build, indent=2) + '\n')
PY

outer=$(readlink /proc/self/ns/net)
for capture in a b; do
  trial="$record/$capture"
  mkdir -p "$trial/config"
  timeout 35 unshare --user --map-root-user --net -- sh -ec '
    ip link set lo up
    exec "$@"
  ' stale-cname-scope "$dotnet" "$record/bin/ResolverStaleCnameScope.dll" \
    "$outer" "$manifest" "$common" "$inputs" "$trial/config" \
    > "$trial/reference.jsonl" 2> "$trial/reference.stderr"
done
python3 - "$record" "${source_paths[@]}" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

record, *paths = sys.argv[1:]
build = json.loads((Path(record) / 'provenance.json').read_text())
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

if subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip() != build['source_commit']:
    raise SystemExit('Source HEAD changed during independent captures')
if any(sha(path) != expected for path, expected in build['source_sha256'].items()):
    raise SystemExit('Committed source changed during independent captures')
if sha(Path(record) / 'bin/ResolverStaleCnameScope.dll') != build['runner_dll_sha256']:
    raise SystemExit('Executed runner DLL changed during independent captures')
PY
python3 -B tools/reference/compare_resolver_stale_cname_scope.py "$record" "$inputs"
