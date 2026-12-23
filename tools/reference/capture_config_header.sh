#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export DOTNET_ROOT="$PWD/.reference/dotnet" DOTNET_CLI_HOME="$PWD/.reference/cli"
export NUGET_PACKAGES="$PWD/.reference/packages" DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
runner="$DOTNET_ROOT/dotnet"
test "$("$runner" --version)" = 10.0.405
out=$(mktemp -d "$PWD/.reference/config-header.XXXXXX")
echo "$out"
core="$PWD/.reference/DnsServer/DnsServerCore/bin/Release"
"$runner" build tools/reference/ConfigHeader/ConfigHeader.csproj -c Release -p:Platform=AnyCPU \
    -p:RestoreLockedMode=true -p:ReferenceBin="$core" -o "$out/bin" >"$out/build.log" 2>&1
digest=$(python3 -c 'import json; print(json.load(open("evidence/s00/review-2026-12-15/reproduction.json"))["build_sha256"]["DnsServerCore"])')
for trial in a b; do
    "$runner" "$out/bin/ConfigHeader.dll" "$digest" evidence/s02/config-header/inputs.tsv >"$out/$trial.jsonl"
done
cmp "$out/a.jsonl" "$out/b.jsonl"
