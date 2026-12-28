#!/usr/bin/env bash
# Build the isolated S15-IO-001 development host against the reviewed S00 pair.
set -euo pipefail
cd "$(dirname "$0")/../../.."
ref=${TDNS_REFERENCE_ROOT:-"$PWD/.reference"}
export DOTNET_ROOT="$ref/dotnet" DOTNET_CLI_HOME="$ref/cli" NUGET_PACKAGES="$ref/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
test "$("$DOTNET_ROOT/dotnet" --version)" = 10.0.405
test "$(git -C "$ref/DnsServer" rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7
test "$(git -C "$ref/TechnitiumLibrary" rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
out="$PWD/.reference/q042-original"
mkdir -p .reference
mkdir "$out"
"$DOTNET_ROOT/dotnet" build tools/perf/q042/Reference/Reference.csproj -c Release \
    -p:RestoreLockedMode=true "-p:ReferenceBin=$ref/DnsServer/DnsServerCore/bin/Release" -o "$out"
test ! -e "$out/Microsoft.Bcl.Cryptography.dll"
