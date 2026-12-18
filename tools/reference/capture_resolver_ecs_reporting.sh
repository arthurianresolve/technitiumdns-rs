#!/usr/bin/env bash
# Original reporting-path observation in disposable loopback-only network namespaces.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
git fetch origin --quiet
git merge-base --is-ancestor origin/dev HEAD || {
  printf 'Local dev does not contain current origin/dev; reconcile before capture\n' >&2
  exit 2
}
mkdir -p .reference/resolver-ecs-reporting-runs
record=$(mktemp -d "$root/.reference/resolver-ecs-reporting-runs/run.XXXXXX")
printf 'Original ECS reporting probe directory: %s\n' "$record"
report_failure() {
  local status=$?
  printf 'Isolated ECS reporting probe failed (exit %s)\n' "$status" >&2
  for log in "$record/peer-source-diff.log" "$record/peer-build.log" "$record/build.log" "$record"/*-*/reference.stderr "$record"/*-*/peer.stderr; do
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

source_commit=$(git rev-parse HEAD)
peer_source_commit=$(python3 -c 'import json; print(json.load(open("evidence/s05/resolver-iterative-unsolicited-ecs-reference.json"))["fixture_build"]["source_commit"])')
git cat-file -e "$peer_source_commit^{commit}"
source_snapshot="$root/.reference/resolver-ecs-reporting-peer-source/$peer_source_commit"
expected_snapshot="$record/peer-source-expected"
mkdir -p "$expected_snapshot"
git archive "$peer_source_commit" | tar -xf - -C "$expected_snapshot"
if test ! -d "$source_snapshot"; then
  mkdir -p "$(dirname "$source_snapshot")"
  mv "$expected_snapshot" "$source_snapshot"
else
  diff -qr "$source_snapshot" "$expected_snapshot" > "$record/peer-source-diff.log"
fi
probe="$source_snapshot/tools/resolver-spike"
cargo +1.99.1 build --locked --offline --manifest-path "$probe/Cargo.toml" \
  --target-dir "$root/.reference/resolver-ecs-reporting-peer-target" --features validation > "$record/peer-build.log" 2>&1
peer_binary="$root/.reference/resolver-ecs-reporting-peer-target/debug/tdns-resolver-spike"
"$dotnet" build tools/reference/ResolverReporting/ResolverReporting.csproj -c Release -p:RestoreLockedMode=true \
  -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project" \
  -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" \
  -o "$record/bin" > "$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
common="$root/evidence/s04/core-wire-reference.json"
inputs="$root/evidence/s05/resolver-iterative-unsolicited-ecs-inputs.json"
source_paths=(
  tools/reference/ResolverReporting/ResolverReporting.csproj
  tools/reference/ResolverReporting/Program.cs
  tools/reference/ResolverValidation/ValidationExchange.cs
  tools/reference/capture_resolver_ecs_reporting.sh
  tools/reference/compare_resolver_ecs_reporting.py
  tools/reference/compare_resolver_iterative_ecs.py
  tools/reference/compare_resolver_iterative.py
  tools/reference/compare_resolver_validation.py
  tools/reference/compare_policy_lists.py
  tools/reference/policy_report_wire.py
  tools/resolver-spike/src/validation_trials/reference_peer.rs
  evidence/s05/resolver-iterative-unsolicited-ecs-inputs.json
  evidence/s05/resolver-iterative-unsolicited-ecs-reference.json
  evidence/s00/review-2026-12-15/reproduction.json
  evidence/s04/core-wire-reference.json
)
python3 - "$record" "$inputs" "$peer_binary" "$dotnet" "$peer_source_commit" "${source_paths[@]}" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

record, inputs, peer, dotnet, peer_source_commit, *paths = sys.argv[1:]
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

status = subprocess.check_output(['git', 'status', '--porcelain', '--', *paths], text=True)
build = {
    'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
    'peer_source_commit': peer_source_commit,
    'peer_tree_verified': True,
    'source_committed': not bool(status.strip()),
    'source_sha256': {path: sha(path) for path in paths},
    'input_sha256': sha(inputs),
    'peer_executable_sha256': sha(peer),
    'runner_dll_sha256': sha(Path(record) / 'bin/ResolverReporting.dll'),
    'dotnet_sdk': subprocess.check_output([dotnet, '--version'], text=True).strip(),
    'technitium_library_commit': subprocess.check_output(
        ['git', '-C', '.reference/TechnitiumLibrary', 'rev-parse', 'HEAD'], text=True).strip(),
    'dns_server_commit': subprocess.check_output(
        ['git', '-C', '.reference/DnsServer', 'rev-parse', 'HEAD'], text=True).strip(),
}
(Path(record) / 'provenance.json').write_text(json.dumps(build, indent=2) + '\n')
PY

root_ip=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["root"])' "$inputs")
test "$root_ip" = 192.0.2.12
outer=$(readlink /proc/self/ns/net)
mapfile -t trials < <(python3 -c 'import json,sys; print(*(r["scenario"] for r in json.load(open(sys.argv[1]))["trials"]),sep="\n")' "$inputs")
test "${#trials[@]}" = 4
run_namespace() {
  if sudo -n true 2>/dev/null; then
    timeout 36 sudo unshare --net -- sh -ec '
      ip link set lo up
      for octet in 12 13 14 15; do ip addr add "192.0.2.$octet/32" dev lo; done
      printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start
      uid=$1 gid=$2
      shift 2
      exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs "$@"
    ' sh "$(id -u)" "$(id -g)" "$@"
  else
    timeout 36 unshare --user --map-root-user --net -- sh -ec '
      ip link set lo up
      for octet in 12 13 14 15; do ip addr add "192.0.2.$octet/32" dev lo; done
      exec "$@"
    ' sh "$@"
  fi
}
for capture in a b; do
  for index in "${!trials[@]}"; do
    trial="$record/$capture-$index"
    mkdir -p "$trial/config"
    cp -r "$record/bin" "$trial/bin"
    printf '. 3600 IN NS a.root.test.\na.root.test. 3600 IN A %s\n' "$root_ip" > "$trial/bin/named.root"
    run_namespace sh -ec '
      trial="$8"
      "$1" "$2" --reference-iterative-peer "$3" "$trial/bin/root-anchors.xml" >"$trial/peer.jsonl" 2>"$trial/peer.stderr" &
      peer=$!
      trap "kill $peer 2>/dev/null || true; wait $peer 2>/dev/null || true" EXIT
      while test ! -s "$trial/bin/root-anchors.xml"; do kill -0 "$peer"; sleep 0.02; done
      "$9" "$trial/bin/ResolverReporting.dll" "$2" "$4" "$5" "$6" "$7" "$trial/config" "$trial/peer.jsonl" >"$trial/reference.jsonl" 2>"$trial/reference.stderr"
      kill -0 "$peer"
    ' isolated-run "$peer_binary" "$outer" "${trials[$index]}" "$manifest" "$common" "$inputs" "$index" "$trial" "$dotnet"
  done
done
python3 -B tools/reference/compare_resolver_ecs_reporting.py "$record" "$inputs"
