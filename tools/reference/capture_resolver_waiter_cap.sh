#!/usr/bin/env bash
# Bounded original same-key waiter observation in two independent .NET processes.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD
source_paths=(
  tools/reference/ResolverWaiterCap/ResolverWaiterCap.csproj
  tools/reference/ResolverWaiterCap/Program.cs
  tools/reference/capture_resolver_waiter_cap.sh
  tools/reference/compare_resolver_waiter_cap.py
  tools/reference/compare_policy_lists.py
  tools/reference/policy_report_wire.py
  evidence/s05/resolver-waiter-cap-inputs.json
  evidence/s00/review-2026-12-15/reproduction.json
  evidence/s04/core-wire-reference.json
)
git ls-files --error-unmatch -- "${source_paths[@]}" >/dev/null
test -z "$(git status --porcelain -- "${source_paths[@]}")"
source_commit=$(git rev-parse HEAD)

mkdir -p .reference/resolver-waiter-cap-runs
record=$(mktemp -d .reference/resolver-waiter-cap-runs/run.XXXXXX)
printf 'Original bounded waiter probe directory: %s\n' "$record"
export DOTNET_ROOT="$PWD/.reference/dotnet" DOTNET_CLI_HOME="$PWD/.reference/cli"
export NUGET_PACKAGES="$PWD/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7

"$dotnet" build tools/reference/ResolverWaiterCap/ResolverWaiterCap.csproj -c Release \
  -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false \
  -p:IncludeSourceRevisionInInformationalVersion=false "-p:PathMap=$PWD=/_/project" \
  -p:ReferenceBin="$PWD/.reference/DnsServer/DnsServerCore/bin/Release" \
  -o "$record/bin" > "$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

python3 -B - "$record" "$source_commit" "${source_paths[@]}" <<'PY'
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
        raise ValueError(f'waiter capture source changed: {path}')
record = {'source_commit': commit, 'source_sha256': digests,
          'runner_dll_sha256': sha(Path(folder) / 'bin/ResolverWaiterCap.dll'),
          'dotnet_sdk': '10.0.405',
          'technitium_library_commit': 'e977ca5c56e0eda080b17fcd6eb4291c108be7db',
          'dns_server_commit': '9c16176002f17d88a255180d2668169411dc39e7'}
(Path(folder) / 'provenance.json').write_text(json.dumps(record, indent=2) + '\n')
PY

parent_netns=$(readlink /proc/self/ns/net)
cpu=$(awk '/Cpus_allowed_list:/ {split($2, cores, /[,-]/); print cores[1]}' /proc/self/status)
test -n "$cpu"
manifest="$PWD/evidence/s00/review-2026-12-15/reproduction.json"
common="$PWD/evidence/s04/core-wire-reference.json"
inputs="$PWD/evidence/s05/resolver-waiter-cap-inputs.json"
runner_sha=$(sha256sum "$record/bin/ResolverWaiterCap.dll" | cut -d' ' -f1)
for capture in a b; do
  mkdir -p "$record/config-$capture"
  timeout 25 unshare --user --map-root-user --net -- sh -ec '
    test "$(ip -o link show | wc -l)" -eq 1
    test -z "$(ip -4 route show)"
    test -z "$(ip -6 route show)"
    ip link set lo up
    exec "$@"
  ' waiter-cap taskset -c "$cpu" "$dotnet" "$record/bin/ResolverWaiterCap.dll" \
    "$parent_netns" "$manifest" "$common" "$inputs" "$record/config-$capture" \
    > "$record/reference-$capture.jsonl" 2> "$record/reference-$capture.stderr"
  test "$(sha256sum "$record/bin/ResolverWaiterCap.dll" | cut -d' ' -f1)" = "$runner_sha"
  test "$(git rev-parse HEAD)" = "$source_commit"
done
python3 -B tools/reference/compare_resolver_waiter_cap.py "$record" --inputs "$inputs"
sha256sum "$record/comparison.json"
