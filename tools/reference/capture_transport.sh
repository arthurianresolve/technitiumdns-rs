#!/usr/bin/env bash
# Compare original and Rust encrypted DNS with a separate .NET/MsQuic client.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"

if [[ ${1:-} == --client-namespace ]]; then
    record=$2
    outer_ns=$3
    manifest=$4
    candidate=$5
    test "$(readlink /proc/self/ns/net)" != "$outer_ns"
    ip link set lo up
    "$candidate" --admin-listen 127.0.0.1:0 \
        --dot-listen 127.0.0.1:54151 --doh2-listen 127.0.0.1:54152 \
        --doh3-listen 127.0.0.1:54153 --doq-listen 127.0.0.1:54154 \
        --proxy-udp-listen 127.0.0.1:54155 --proxy-tcp-listen 127.0.0.1:54156 --proxy-trust '!127.0.0.2' --proxy-trust 127.0.0.0/24 \
        --tls-cert "$record/local.crt" --tls-key "$record/local.key" \
        >"$record/rustd.log" 2>"$record/rustd.stderr" &
    child=$!
    trap 'kill "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true' EXIT
    for _ in {1..100}; do
        if rg --quiet "DoQ listening on" "$record/rustd.log"; then
            break
        fi
        sleep 0.05
    done
    rg --quiet "DoQ listening on" "$record/rustd.log"
    LD_LIBRARY_PATH="$TDNS_REFERENCE_MSQUIC_LIB" "$DOTNET_ROOT/dotnet" "$record/bin/TransportInterop.dll" candidate "$record" "$outer_ns" "$manifest"
    kill -TERM "$child"
    wait "$child"
    trap - EXIT
    exit
fi

if [[ $(uname -m) != x86_64 ]] || ! rg --quiet '^VERSION_ID="13"$' /etc/os-release; then
    echo "The pinned MsQuic package is for Debian 13 x86_64" >&2
    exit 2
fi
deps="$root/.reference/transport-deps/msquic-2.6.3"
mkdir -p "$deps" .reference/transport-runs
record=$(mktemp -d "$root/.reference/transport-runs/run.XXXXXX")
printf 'Transport interoperability capture directory %s\n' "$record"
package="$deps/libmsquic.deb"
if [[ ! -f $package ]]; then
    curl -fsSL --retry 2 -o "$record/libmsquic.deb" \
        https://packages.microsoft.com/debian/13/prod/pool/main/libm/libmsquic/libmsquic_2.6.3_amd64.deb
    mv "$record/libmsquic.deb" "$package"
fi
printf '%s  %s\n' ec8fbb2509a751d2608f2262e3be78b52139767b35c3cf6a6ce0d08d55de6f60 "$package" | sha256sum --check
dpkg-deb -x "$package" "$deps/root"
export TDNS_REFERENCE_MSQUIC_LIB="$deps/root/usr/lib/x86_64-linux-gnu"
export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7
"$dotnet" build tools/reference/TransportInterop/TransportInterop.csproj -c Release -p:RestoreLockedMode=true \
    -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" \
    -o "$record/bin" >"$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"

trap 'rm -f -- "$record/local.key" "$record/server.pfx" "$record/repeat/server.pfx"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -addext basicConstraints=critical,CA:FALSE \
    -addext extendedKeyUsage=serverAuth -keyout "$record/local.key" -out "$record/local.crt" \
    >"$record/cert.log" 2>&1
openssl pkcs12 -export -in "$record/local.crt" -inkey "$record/local.key" -out "$record/server.pfx" \
    -passout pass:disposable
mkdir "$record/trust" "$record/repeat"
cp "$record/server.pfx" "$record/repeat/server.pfx"
export SSL_CERT_FILE="$record/local.crt" SSL_CERT_DIR="$record/trust"
manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
outer_ns=$(readlink /proc/self/ns/net)
for capture in a b; do
    config=$record
    if [[ $capture == b ]]; then config="$record/repeat"; fi
    LD_LIBRARY_PATH="$TDNS_REFERENCE_MSQUIC_LIB" timeout 25 unshare --user --map-root-user --net -- sh -ec '
        ip link set lo up
        exec "$@"
    ' encrypted "$dotnet" "$record/bin/TransportInterop.dll" reference "$config" "$outer_ns" "$manifest" \
        >"$record/reference-$capture.jsonl" 2>"$record/reference-$capture.stderr"
done
cargo +1.99.1 build --locked --offline -p tdnsd --message-format=json >"$record/rust-build.jsonl"
candidate=$(python3 -c '
import json, sys
for line in sys.stdin:
    row = json.loads(line)
    if row.get("reason") == "compiler-artifact" and row["target"]["name"] == "tdnsd" and row.get("executable"):
        print(row["executable"])
        break
else:
    raise SystemExit("cannot find the built daemon")
' <"$record/rust-build.jsonl")
sha256sum "$candidate" >"$record/rust-sha256.txt"
timeout 25 unshare --user --map-root-user --net -- "$root/tools/reference/capture_transport.sh" \
    --client-namespace "$record" "$outer_ns" "$manifest" "$candidate" >"$record/rust.jsonl" 2>"$record/rust.stderr"
python3 tools/reference/compare_transport.py "$record"
