#!/usr/bin/env bash
# Original Technitium iterative client-path observation.
# All DNS is confined to a fresh loopback-only network namespace.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
case "${1:-}" in
  '') fixture=resolver-iterative; comparator=compare_resolver_iterative; expected_trials=8 ;;
  --unsolicited-ecs) fixture=resolver-iterative-unsolicited-ecs; comparator=compare_resolver_iterative_ecs; expected_trials=4 ;;
  *) printf 'Usage: %s [--unsolicited-ecs]\n' "$0" >&2; exit 2 ;;
esac
test "$#" -le 1
mkdir -p ".reference/$fixture-runs"
record=$(mktemp -d "$root/.reference/$fixture-runs/run.XXXXXX")
printf 'Original iterative probe directory: %s\n' "$record"
report_failure() {
  local status=$?
  printf 'Isolated iterative probe failed (exit %s)\n' "$status" >&2
  for log in "$record/peer-build.log" "$record/build.log" "$record"/*-*/reference.stderr "$record"/*-*/peer.stderr; do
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

probe="$root/tools/resolver-spike"
cargo +1.99.1 build --locked --offline --manifest-path "$probe/Cargo.toml" --target-dir "$probe/target/validation" --features validation > "$record/peer-build.log" 2>&1
"$dotnet" build tools/reference/ResolverValidation/ResolverValidation.csproj -c Release -p:RestoreLockedMode=true \
  -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project" \
  -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" \
  -o "$record/bin" > "$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
common="$root/evidence/s04/core-wire-reference.json"
inputs="$root/evidence/s05/$fixture-inputs.json"
if test "$fixture" = resolver-iterative-unsolicited-ecs; then
  if test -n "$(git status --porcelain)"; then
    printf 'Iterative ECS capture requires a clean committed source tree\n' >&2
    exit 2
  fi
  source_paths=(
    tools/reference/capture_resolver_iterative.sh
    tools/reference/compare_resolver_iterative_ecs.py
    tools/reference/ResolverValidation/Program.cs
    tools/resolver-spike/src/validation_trials/reference_peer.rs
    evidence/s05/resolver-iterative-unsolicited-ecs-inputs.json
  )
  git ls-files --error-unmatch -- "${source_paths[@]}" >/dev/null
  python3 - "$record" "$inputs" "$probe/target/validation/debug/tdns-resolver-spike" "$dotnet" "${source_paths[@]}" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

record, inputs, peer, dotnet, *paths = sys.argv[1:]
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

build = {
    'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
    'source_sha256': {path: sha(path) for path in paths},
    'input_sha256': sha(inputs),
    'peer_executable_sha256': sha(peer),
    'runner_dll_sha256': sha(Path(record) / 'bin/ResolverValidation.dll'),
    'dotnet_sdk': subprocess.check_output([dotnet, '--version'], text=True).strip(),
    'technitium_library_commit': subprocess.check_output(
        ['git', '-C', '.reference/TechnitiumLibrary', 'rev-parse', 'HEAD'], text=True).strip(),
    'dns_server_commit': subprocess.check_output(
        ['git', '-C', '.reference/DnsServer', 'rev-parse', 'HEAD'], text=True).strip(),
}
(Path(record) / 'provenance.json').write_text(json.dumps(build, indent=2) + '\n')
PY
fi
root_ip=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["root"])' "$inputs")
test "$root_ip" = 192.0.2.12
outer=$(readlink /proc/self/ns/net)
mapfile -t trials < <(python3 -c 'import json,sys; print(*(r["scenario"] for r in json.load(open(sys.argv[1]))["trials"]),sep="\n")' "$inputs")
test "${#trials[@]}" = "$expected_trials"
run_namespace() {
  if sudo -n true 2>/dev/null; then
    timeout 36 sudo unshare --net -- sh -ec '
      ip link set lo up
      for octet in 12 13 14 15; do ip addr add "192.0.2.$octet/32" dev lo; done
      sysctl -qw net.ipv4.ip_unprivileged_port_start=0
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
    # Private root hints, no Internet authorities.
    printf '. 3600 IN NS a.root.test.\na.root.test. 3600 IN A %s\n' "$root_ip" > "$trial/bin/named.root"
    # Assign only RFC5737 test addresses to this disposable loopback network.
    run_namespace sh -ec '
      trial="$8"
      "$1" "$2" --reference-iterative-peer "$3" "$trial/bin/root-anchors.xml" >"$trial/peer.jsonl" 2>"$trial/peer.stderr" &
      peer=$!
      trap "kill $peer 2>/dev/null || true; wait $peer 2>/dev/null || true" EXIT
      while test ! -s "$trial/bin/root-anchors.xml"; do kill -0 "$peer"; sleep 0.02; done
      "$9" "$trial/bin/ResolverValidation.dll" "$2" "$4" "$5" "$6" "$7" "$trial/config" "$trial/peer.jsonl" >"$trial/reference.jsonl" 2>"$trial/reference.stderr"
      kill -0 "$peer"
    ' isolated-run "$probe/target/validation/debug/tdns-resolver-spike" "$outer" "${trials[$index]}" "$manifest" "$common" "$inputs" "$index" "$trial" "$dotnet"
  done
done
python3 -B "tools/reference/$comparator.py" "$record" "$inputs"
