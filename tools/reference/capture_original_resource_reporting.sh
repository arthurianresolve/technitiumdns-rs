#!/usr/bin/env bash
# Two fresh, source-pinned original-server Q046 telemetry runs in isolated netns.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD || {
    printf 'Local candidate does not include the current origin/dev tip\n' >&2
    exit 2
}

source_paths=(
    tools/reference/OriginalResourceReporting/OriginalResourceReporting.csproj
    tools/reference/OriginalResourceReporting/Program.cs
    tools/reference/capture_original_resource_reporting.sh
    tools/reference/compare_original_resource_reporting.py
    evidence/material-improvements/original-resource-input.json
    evidence/s00/review-2026-12-15/reproduction.json
    evidence/s04/core-wire-reference.json
)
git ls-files --error-unmatch -- "${source_paths[@]}" >/dev/null
test -z "$(git status --porcelain -- "${source_paths[@]}")"
source_commit=$(git rev-parse HEAD)

mkdir -p .reference/original-resource-reporting-runs
record=$(mktemp -d "$root/.reference/original-resource-reporting-runs/run.XXXXXX")
printf 'Original Q046 resource capture directory: %s\n' "$record"
report_failure() {
    local status=$?
    printf 'Original Q046 resource capture failed (exit %s)\n' "$status" >&2
    for log in "$record/build.log" "$record"/*/reference.stderr; do
        if test -f "$log"; then
            printf '\n### %s\n' "$log" >&2
            tail -n 50 "$log" >&2
        fi
    done
    exit "$status"
}
trap report_failure ERR
trap 'rm -f -- "$record/local.key" "$record"/*/config/server.pfx' EXIT

export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7

inputs="$root/evidence/material-improvements/original-resource-input.json"
manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
common="$root/evidence/s04/core-wire-reference.json"
tls_host=$(python3 - "$inputs" <<'PY'
import json, re, sys
host = json.load(open(sys.argv[1]))['tls_host']
if not re.fullmatch(r'[a-z0-9.-]+', host):
    raise SystemExit('invalid synthetic TLS hostname')
print(host)
PY
)

"$dotnet" build tools/reference/OriginalResourceReporting/OriginalResourceReporting.csproj -c Release \
    -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false \
    -p:IncludeSourceRevisionInInformationalVersion=false "-p:PathMap=$root=/_/project" \
    -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" \
    -o "$record/bin" >"$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj "/CN=$tls_host" -addext "subjectAltName=DNS:$tls_host" \
    -addext basicConstraints=critical,CA:FALSE -addext extendedKeyUsage=serverAuth \
    -keyout "$record/local.key" -out "$record/local.crt" >"$record/cert.log" 2>&1
mkdir "$record/trust"
export SSL_CERT_FILE="$record/local.crt" SSL_CERT_DIR="$record/trust"

python3 - "$record" "$source_commit" "$inputs" "${source_paths[@]}" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

record, commit, inputs, *paths = sys.argv[1:]
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

digests = {path: sha(path) for path in paths}
for path, digest in digests.items():
    blob = subprocess.check_output(['git', 'show', f'{commit}:{path}'])
    if hashlib.sha256(blob).hexdigest() != digest:
        raise ValueError(f'Original capture source changed: {path}')
provenance = {
    'source_commit': commit,
    'source_sha256': digests,
    'input_sha256': sha(inputs),
    'runner_dll_sha256': sha(Path(record) / 'bin/OriginalResourceReporting.dll'),
    'dotnet_sdk': '10.0.405',
    'dns_server_commit': '9c16176002f17d88a255180d2668169411dc39e7',
    'technitium_library_commit': 'e977ca5c56e0eda080b17fcd6eb4291c108be7db',
}
(Path(record) / 'provenance.json').write_text(json.dumps(provenance, indent=2) + '\n')
PY

outer_ns=$(readlink /proc/self/ns/net)
cpu=$(awk '/Cpus_allowed_list:/ {split($2, cores, /[,-]/); print cores[1]}' /proc/self/status)
test -n "$cpu"
runner_sha=$(sha256sum "$record/bin/OriginalResourceReporting.dll" | cut -d' ' -f1)
for capture in a b; do
    trial="$record/$capture"
    mkdir -p "$trial/config"
    openssl pkcs12 -export -in "$record/local.crt" -inkey "$record/local.key" \
        -out "$trial/config/server.pfx" -passout pass:disposable >/dev/null 2>&1
    timeout 24 unshare --user --map-root-user --net -- sh -ec '
        test -z "$(ip -4 route show)"
        test -z "$(ip -6 route show)"
        ip link set lo up
        ip address add 192.0.2.13/32 dev lo
        ip address add 192.0.2.14/32 dev lo
        ip address add 192.0.2.15/32 dev lo
        exec taskset -c "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8"
    ' original-resource-report "$cpu" "$dotnet" "$record/bin/OriginalResourceReporting.dll" \
        "$outer_ns" "$manifest" "$common" "$inputs" "$trial/config" \
        >"$trial/reference.jsonl" 2>"$trial/reference.stderr"
    test ! -s "$trial/reference.stderr"
    test "$(sha256sum "$record/bin/OriginalResourceReporting.dll" | cut -d' ' -f1)" = "$runner_sha"
    test "$(git rev-parse HEAD)" = "$source_commit"
done

python3 -B tools/reference/compare_original_resource_reporting.py "$record" --inputs "$inputs" --controls
sha256sum "$record/comparison.json"
evidence_dir="$root/evidence/material-improvements/original-resource-reporting"
cp -- "$record/comparison.json" "$evidence_dir/comparison.json"
cp -- "$record/observations.json" "$evidence_dir/observations.json"
