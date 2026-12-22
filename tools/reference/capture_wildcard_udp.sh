#!/usr/bin/env bash
# S03-UDP-DEST-001. TDNS_REFERENCE_ROOT may point at another checkout's pinned inputs.
set -euo pipefail
cd "$(dirname "$0")/../.."
ref=${TDNS_REFERENCE_ROOT:-"$PWD/.reference"}
mkdir -p .reference
run=$(mktemp -d "$PWD/.reference/wildcard-udp.XXXXXX")
echo "$run"
export DOTNET_ROOT="$ref/dotnet" DOTNET_CLI_HOME="$ref/cli" NUGET_PACKAGES="$ref/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
test "$("$DOTNET_ROOT/dotnet" --version)" = 10.0.405
test "$(git -C "$ref/DnsServer" rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7
test "$(git -C "$ref/TechnitiumLibrary" rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
"$DOTNET_ROOT/dotnet" build tools/reference/WildcardUdp/WildcardUdp.csproj -c Release -p:RestoreLockedMode=true \
    "-p:ReferenceBin=$ref/DnsServer/DnsServerCore/bin/Release" -o "$run/bin" >"$run/build.log"
test ! -e "$run/bin/Microsoft.Bcl.Cryptography.dll"
cargo +1.99.1 build --release --locked --offline -p tdnsd --message-format=json >"$run/cargo.jsonl"
daemon=$(python3 -c 'import json,sys; print(next(r["executable"] for r in map(json.loads,sys.stdin) if r.get("executable") and r["target"]["name"]=="tdnsd"))' <"$run/cargo.jsonl")
outer=$(readlink /proc/self/ns/net)
for actor in reference rust; do
    for pass in a b; do
        timeout 65 unshare --user --map-root-user --net -- sh -ec '
            ip link set lo up
            ip -6 addr add fe80::53/64 dev lo nodad
            exec python3 -B tools/reference/capture_wildcard_udp.py "$@"
        ' probe "$actor" "$run/$actor-$pass" "$outer" "$DOTNET_ROOT/dotnet" "$run/bin/WildcardUdp.dll" "$daemon"
    done
done
python3 -B tools/reference/compare_wildcard_udp.py "$run"
