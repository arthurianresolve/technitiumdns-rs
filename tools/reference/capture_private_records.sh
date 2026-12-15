#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
test -f .reference/build.json
out=$(mktemp -d "$PWD/.reference/private-records.XXXXXX")
export DOTNET_ROOT="$PWD/.reference/dotnet"
export DOTNET_CLI_HOME="$PWD/.reference/cli"
export NUGET_PACKAGES="$PWD/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
export DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true

dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
"$dotnet" build tools/reference/PrivateRecords/PrivateRecords.csproj \
    -c Release -p:Platform=AnyCPU -p:RestoreLockedMode=true \
    -p:ReferenceBin="$PWD/.reference/TechnitiumLibrary/bin" \
    -o "$out/bin" >"$out/build.log" 2>&1

for run in a b; do
    "$dotnet" "$out/bin/PrivateRecords.dll" .reference/build.json >"$out/run-$run.jsonl"
    "$dotnet" "$out/bin/PrivateRecords.dll" .reference/build.json --zones >"$out/zone-$run.jsonl"
done
cmp "$out/run-a.jsonl" "$out/run-b.jsonl"
cmp "$out/zone-a.jsonl" "$out/zone-b.jsonl"
sha256sum "$out/run-a.jsonl" "$out/zone-a.jsonl"
printf '%s\n' "$out"
