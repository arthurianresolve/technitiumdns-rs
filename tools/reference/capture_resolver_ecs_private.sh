#!/usr/bin/env bash
# Pinned original ECS privacy behavior in disposable loopback-only namespaces.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD || {
  printf 'Local dev does not contain current origin/dev; reconcile before capture\n' >&2
  exit 2
}
mkdir -p .reference/resolver-ecs-private-runs
record=$(mktemp -d "$root/.reference/resolver-ecs-private-runs/run.XXXXXX")
printf 'Original ECS private-source probe directory: %s\n' "$record"
report_failure() {
  local status=$?
  printf 'Isolated ECS private-source probe failed (exit %s)\n' "$status" >&2
  for log in "$record/build.log" "$record"/*/reference.stderr; do
    if test -f "$log"; then
      printf '\n### %s\n' "$log" >&2
      tail -n 55 "$log" >&2
    fi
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
"$dotnet" build tools/reference/ResolverEcsPrivate/ResolverEcsPrivate.csproj -c Release -p:RestoreLockedMode=true \
  -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project" \
  -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" \
  -o "$record/bin" > "$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
common="$root/evidence/s04/core-wire-reference.json"
inputs="$root/evidence/s05/resolver-ecs-private-source-inputs.json"
source_paths=(
  tools/reference/ResolverEcsPrivate/ResolverEcsPrivate.csproj
  tools/reference/ResolverEcsPrivate/Program.cs
  tools/reference/capture_resolver_ecs_private.sh
  tools/reference/compare_resolver_ecs_private.py
  tools/reference/compare_policy_lists.py
  tools/reference/compare_resolver_ecs_wire.py
  tools/reference/policy_report_wire.py
  evidence/s05/resolver-ecs-private-source-inputs.json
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
build = {
    'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
    'source_committed': not bool(status.strip()),
    'source_sha256': {path: sha(path) for path in paths},
    'input_sha256': sha(inputs),
    'runner_dll_sha256': sha(Path(record) / 'bin/ResolverEcsPrivate.dll'),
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
  for index in 0 1 2; do
    trial="$record/$capture-$index"
    mkdir -p "$trial/config"
    timeout 30 unshare --user --map-root-user --net -- sh -ec '
      ip link set lo up
      ip address add 192.0.2.31/32 dev lo
      ip address add 192.0.2.32/32 dev lo
      exec "$@"
    ' resolver-ecs-private "$dotnet" "$record/bin/ResolverEcsPrivate.dll" \
      "$outer" "$manifest" "$common" "$inputs" "$index" "$trial/config" \
      > "$trial/reference.jsonl" 2> "$trial/reference.stderr"
  done
done
python3 -B tools/reference/compare_resolver_ecs_private.py "$record" "$inputs"
