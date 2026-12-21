#!/usr/bin/env bash
# Q027 original-server failure publication across stale expiry.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
root=$PWD
export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7
record=$(mktemp -d "$root/.reference/expired-stale-failure.XXXXXX")
echo "Original capture directory $record"
project=tools/reference/ResolverReply
inputs=evidence/s05/resolver-expired-stale-failure-inputs.json
sources=("$project" "$inputs" tools/reference/{capture_expired_stale_failure.sh,compare_expired_stale_failure.py,compare_policy_lists.py,compare_resolver_sharing.py,compare_resolver_stale.py,policy_report_wire.py})
test -z "$(git status --porcelain --untracked-files=all -- "${sources[@]}")"
git rev-parse HEAD > "$record/source-commit"
"$dotnet" build "$project/ResolverReply.csproj" -c Release -p:RestoreLockedMode=true \
    -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project" \
    -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" \
    -o "$record/bin" > "$record/build.log" 2>&1
binary="$record/bin/ResolverReply.dll"
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"
sha256sum "$binary" > "$record/runner.sha256"
outer=$(readlink /proc/self/ns/net)
for run in a b; do
    mkdir "$record/config-$run"
    timeout 25 unshare --user --map-root-user --net sh -ec 'ip link set lo up; exec "$@"' sh \
        "$dotnet" "$binary" "$outer" evidence/s00/review-2026-12-15/reproduction.json \
        evidence/s04/core-wire-reference.json "$inputs" "$record/config-$run" --stale \
        > "$record/reference-$run.jsonl" 2> "$record/reference-$run.stderr"
done
test "$(git rev-parse HEAD)" = "$(cat "$record/source-commit")"
test -z "$(git status --porcelain --untracked-files=all -- "${sources[@]}")"
sha256sum --check "$record/runner.sha256"
python3 -B tools/reference/compare_expired_stale_failure.py "$record"
