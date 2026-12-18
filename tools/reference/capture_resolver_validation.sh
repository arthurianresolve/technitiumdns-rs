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
    *) printf 'Usage: %s [--stale|--stale-retry|--stale-aaaa|--stale-expiry|--edns-isolation|--no-do|--no-edns|--cold-cd|--no-edns-cd|--dual-signature|--failure-expiry|--negative-proof|--negative-semantics]\n' "$0" >&2; exit 2 ;;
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
cargo +1.99.1 build --locked --offline --manifest-path "$probe/Cargo.toml" --target-dir "$probe/target/validation" \
    --features validation > "$record/peer-build.log" 2>&1
"$dotnet" build tools/reference/ResolverValidation/ResolverValidation.csproj -c Release -p:RestoreLockedMode=true \
    -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project" \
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
        ' resolver-validation "$probe/target/validation/debug/tdns-resolver-spike" "${trials[$index]}" \
            "$outer" "$manifest" "$common" "$inputs" "$index"
    done
done
python3 "tools/reference/$comparator.py" "$record" "$inputs"
