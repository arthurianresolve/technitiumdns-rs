#!/usr/bin/env bash
# Capture the pinned server validating synthetic DNSSEC replies from a loopback-only peer.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
test "$#" -le 1
case "${1:-}" in
    '') fixture=resolver-validation; comparator=compare_resolver_validation ;;
    --stale) fixture=resolver-signed-stale; comparator=compare_resolver_signed_stale ;;
    --stale-retry) fixture=resolver-signed-stale-retry; comparator=compare_resolver_signed_stale ;;
    --stale-aaaa) fixture=resolver-signed-stale-aaaa; comparator=compare_resolver_signed_stale ;;
    --stale-expiry) fixture=resolver-signed-stale-expiry; comparator=compare_resolver_signed_stale_expiry ;;
    --edns-isolation) fixture=resolver-validation-edns; comparator=compare_resolver_validation_edns ;;
    --no-do) fixture=resolver-validation-no-do; comparator=compare_resolver_validation_no_do ;;
    --no-edns) fixture=resolver-validation-no-edns; comparator=compare_resolver_validation_no_edns ;;
    --cold-cd) fixture=resolver-validation-cold-cd; comparator=compare_resolver_validation_cold_cd ;;
    --no-edns-cd) fixture=resolver-validation-no-edns-cd; comparator=compare_resolver_validation_no_edns_cd ;;
    --no-do-cd) fixture=resolver-validation-no-do-cd; comparator=compare_resolver_validation_no_do_cd ;;
    --dual-signature) fixture=resolver-validation-dual-signature; comparator=compare_resolver_validation_dual_signature ;;
    --failure-expiry) fixture=resolver-validation-failure-expiry; comparator=compare_resolver_validation_failure_expiry ;;
    --negative-proof) fixture=resolver-negative-proof; comparator=compare_resolver_negative_proof ;;
    --negative-semantics) fixture=resolver-negative-semantic; comparator=compare_resolver_negative_semantic ;;
    --ecs) fixture=resolver-validation-ecs; comparator=compare_resolver_validation_ecs ;;
    *) printf 'Usage: %s [--stale|--stale-retry|--stale-aaaa|--stale-expiry|--edns-isolation|--no-do|--no-edns|--cold-cd|--no-edns-cd|--dual-signature|--failure-expiry|--negative-proof|--negative-semantics|--ecs]\n' "$0" >&2; exit 2 ;;
esac
mkdir -p ".reference/$fixture-runs"
record=$(mktemp -d "$root/.reference/$fixture-runs/run.XXXXXX")
printf 'Resolver validation capture directory %s\n' "$record"

export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7

probe="$root/tools/resolver-spike"
if [[ ${1:-} == --ecs ]]; then
    source_commit=$(git rev-parse HEAD)
    mkdir -p "$record/source"
    git archive "$source_commit" crates tools/resolver-spike tools/reference/ResolverValidation evidence/s05 \
        | tar -xf - -C "$record/source"
    probe="$record/source/tools/resolver-spike"
    runner="$record/source/tools/reference/ResolverValidation"
    peer_target="$record/peer-target"
    runner_intermediate=("-p:BaseIntermediateOutputPath=$record/runner-obj/"
        "-p:MSBuildProjectExtensionsPath=$record/runner-obj/")
    python3 - "$record" "$source_commit" "$root" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

record, commit, root = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
overlay = Path('tools/resolver-spike/src/validation_trials/reference_peer.rs')
runner = Path('tools/reference/ResolverValidation/Program.cs')
imports = [
    'tools/reference/compare_policy_lists.py',
    'tools/reference/compare_resolver_validation.py',
    'tools/reference/policy_report_wire.py',
]
references = [
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
]
tree = lambda path: subprocess.check_output(
    ['git', '-C', str(root), 'rev-parse', f'{commit}:{path}'], text=True).strip()
digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
(record / 'source-provenance.json').write_text(json.dumps({
    'archive_commit': commit,
    'archive_crates_tree': tree('crates'),
    'archive_probe_tree': tree('tools/resolver-spike'),
    'archive_runner_tree': tree('tools/reference/ResolverValidation'),
    'archive_evidence_tree': tree('evidence/s05'),
    'overlay': str(overlay),
    'overlay_sha256': digest(root / overlay),
    'archived_overlay_sha256': digest(record / 'source' / overlay),
    'runner_source_sha256': digest(root / runner),
    'archived_runner_source_sha256': digest(record / 'source' / runner),
    'capture_script_sha256': digest(root / 'tools/reference/capture_resolver_validation.sh'),
    'comparator_sha256': digest(root / 'tools/reference/compare_resolver_validation_ecs.py'),
    'comparator_imports_sha256': {path: digest(root / path) for path in imports},
    'reference_inputs_sha256': {path: digest(root / path) for path in references},
    'inputs_sha256': digest(root / 'evidence/s05/resolver-validation-ecs-inputs.json'),
}, indent=2) + '\n')
PY
    cp "$root/tools/resolver-spike/src/validation_trials/reference_peer.rs" \
        "$probe/src/validation_trials/reference_peer.rs"
    cp "$root/tools/reference/ResolverValidation/Program.cs" "$runner/Program.cs"
else
    peer_target="$probe/target/validation"
    runner="$root/tools/reference/ResolverValidation"
    runner_intermediate=()
fi
cargo +1.99.1 build --locked --offline --manifest-path "$probe/Cargo.toml" --target-dir "$peer_target" \
    --features validation > "$record/peer-build.log" 2>&1
"$dotnet" build "$runner/ResolverValidation.csproj" -c Release -p:RestoreLockedMode=true \
    -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project" \
    "${runner_intermediate[@]}" \
    -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" \
    -o "$record/bin" > "$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"
test ! -e "$record/bin/root-anchors.xml"

manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
common="$root/evidence/s04/core-wire-reference.json"
inputs="$root/evidence/s05/$fixture-inputs.json"
outer=$(readlink /proc/self/ns/net)
trial_timeout=14
if [[ ${1:-} == --failure-expiry || ${1:-} == --stale-expiry ]]; then trial_timeout=28; fi
if [[ ${1:-} == --ecs ]]; then trial_timeout=22; fi
mapfile -t trials < <(python3 -c 'import json, sys; print(*(trial["scenario"] for trial in json.load(open(sys.argv[1]))["trials"]), sep="\n")' "$inputs")
test "${#trials[@]}" -gt 0
for capture in a b; do
    for index in "${!trials[@]}"; do
        trial="$record/$capture-$index"
        mkdir -p "$trial/config"
        cp -r "$record/bin" "$trial/bin"
        trial="$trial" timeout "$trial_timeout" unshare --user --map-root-user --net -- sh -ec '
            ip link set lo up
            binary=$1
            scenario=$2
            shift 2
            case "$scenario" in
                stale_*) "$binary" "$1" --reference-peer "$scenario" "$trial/bin/root-anchors.xml" "$trial/config" >"$trial/peer.jsonl" 2>"$trial/peer.stderr" & ;;
                *) "$binary" "$1" --reference-peer "$scenario" "$trial/bin/root-anchors.xml" >"$trial/peer.jsonl" 2>"$trial/peer.stderr" & ;;
            esac
            peer=$!
            trap "kill $peer 2>/dev/null || true; wait $peer 2>/dev/null || true" EXIT
            while test ! -s "$trial/bin/root-anchors.xml"; do kill -0 "$peer"; sleep 0.02; done
            "$DOTNET_ROOT/dotnet" "$trial/bin/ResolverValidation.dll" "$@" "$trial/config" "$trial/peer.jsonl" \
                > "$trial/reference.jsonl" 2> "$trial/reference.stderr"
            kill -0 "$peer"
        ' resolver-validation "$peer_target/debug/tdns-resolver-spike" "${trials[$index]}" \
            "$outer" "$manifest" "$common" "$inputs" "$index"
        if [[ ${1:-} == --ecs ]]; then
            python3 - "$trial" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

trial = Path(sys.argv[1])
digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
paths = {
    'trust_anchor_sha256': trial / 'bin/root-anchors.xml',
    'peer_packets_sha256': trial / 'peer.jsonl',
    'runner_sha256': trial / 'bin/ResolverValidation.dll',
}
(trial / 'provenance.json').write_text(json.dumps({
    **{key: digest(path) for key, path in paths.items()},
    'signed_peer_response_sha256': [
        hashlib.sha256(bytes.fromhex(json.loads(line)['response_hex'])).hexdigest()
        for line in (trial / 'peer.jsonl').read_text().splitlines()
    ],
}, indent=2) + '\n')
PY
        fi
    done
done
python3 "tools/reference/$comparator.py" "$record" "$inputs"
