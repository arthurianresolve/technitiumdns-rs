#!/usr/bin/env bash
# Development reference only. Run after bootstrap.sh and the locked peer build.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
test "$("$DOTNET_ROOT/dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7
bin=$(mktemp -d "$root/.reference/forwarding.XXXXXX")
"$DOTNET_ROOT/dotnet" build tools/reference/ResolverValidation/ResolverValidation.csproj -c Release \
  -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project" \
  -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" -o "$bin"
test ! -e "$bin/Microsoft.Bcl.Cryptography.dll"
timeout 200 sudo unshare --net -- sh -ec '
    ip link set lo up
    exec setpriv --reuid="$1" --regid="$2" --clear-groups --no-new-privs python3 -Bu tools/reference/capture_encrypted_forwarding.py "$3" "$4" "$5"
' sh "$(id -u)" "$(id -g)" "$bin" "$root/target/debug/tdns-resolver-spike" "$(readlink /proc/self/ns/net)"
