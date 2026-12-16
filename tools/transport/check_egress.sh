#!/usr/bin/env bash
# Run Q031 against a controlled peer on a separate kernel network.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"

if [[ ${1:-} != --in-namespace ]]; then
    mkdir -p .reference/egress-runs
    record=$(mktemp -d "$root/.reference/egress-runs/run.XXXXXX")
    printf "Q031 run directory %s\n" "$record"
    mode=${1:-rust}
    case "$mode" in
        rust)
            build=$(cargo +1.99.1 test --locked --offline -p tdns-transport --test egress --no-run --message-format=json)
            runner=$(python3 -c '
import json, sys
for line in sys.stdin:
    value = json.loads(line)
    if value.get("reason") == "compiler-artifact" and value["target"]["name"] == "egress":
        if value.get("executable"):
            print(value["executable"])
            break
else:
    raise SystemExit("cannot find the egress test binary")
' <<<"$build")
            ;;
        --daemon)
            cargo +1.99.1 build --locked --offline -p tdnsd
            runner="$root/target/debug/tdnsd"
            ;;
        --reference)
            export DOTNET_ROOT="$root/.reference/dotnet"
            export DOTNET_CLI_HOME="$root/.reference/cli"
            export NUGET_PACKAGES="$root/.reference/packages"
            export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
            export DOTNET_GENERATE_ASPNET_CERTIFICATE=false DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
            test "$("$DOTNET_ROOT/dotnet" --version)" = 10.0.405
            test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
            "$DOTNET_ROOT/dotnet" build tools/reference/Egress/Egress.csproj -c Release \
                -p:Platform=AnyCPU -p:RestoreLockedMode=true \
                -p:ReferenceBin="$root/.reference/TechnitiumLibrary/bin" \
                -o "$record/bin" >"$record/build.log" 2>&1
            runner="$record/bin/Egress.dll"
            ;;
        *)
            echo "usage: tools/transport/check_egress.sh [--reference|--daemon]" >&2
            exit 2
            ;;
    esac
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
        -subj /CN=egress.example -addext subjectAltName=DNS:egress.example \
        -addext basicConstraints=critical,CA:FALSE -addext extendedKeyUsage=serverAuth \
        -keyout "$record/key.pem" -out "$record/cert.pem" >"$record/openssl.log" 2>&1
    trap 'rm -f -- "$record/key.pem"' EXIT
    unshare --user --map-root-user --net -- "$root/tools/transport/check_egress.sh" \
        --in-namespace "$record" "$runner" "$(readlink /proc/self/ns/net)" "$mode"
    if [[ $mode == --daemon ]]; then
        python3 tools/transport/daemon_egress.py compare "$record"
    else
        python3 tools/transport/egress_peer.py compare "$record"
    fi
    exit
fi

record=$2
runner=$3
outer_ns=$4
mode=$5
export TDNS_EGRESS_NS
TDNS_EGRESS_NS=$(readlink /proc/self/ns/net)
if [[ $TDNS_EGRESS_NS == "$outer_ns" ]]; then
    echo "egress checks require a fresh client network namespace" >&2
    exit 1
fi

wait_for_file() {
    local file=$1
    for _ in {1..100}; do
        [[ ! -e $file ]] || return 0
        sleep 0.05
    done
    echo "timed out waiting for $file" >&2
    return 1
}

unshare --net -- bash -c '
    set -euo pipefail
    printf "%s\n" "$$" > "$1/peer.pid"
    for _ in {1..100}; do
        if [[ -e $1/peer-configured ]]; then
            exec python3 "$2/tools/transport/egress_peer.py" serve "$1"
        fi
        sleep 0.05
    done
    exit 1
' peer "$record" "$root" >"$record/peer-stdout.log" 2>"$record/peer-stderr.log" &
peer=$!
trap 'kill "$peer" 2>/dev/null || true; wait "$peer" 2>/dev/null || true' EXIT
wait_for_file "$record/peer.pid"
[[ $(cat "$record/peer.pid") == "$peer" ]]
[[ $(readlink "/proc/$peer/ns/net") != "$TDNS_EGRESS_NS" ]]

ip link set lo up
ip link add tdns-node type veth peer name tdns-peer
ip link set tdns-peer netns "$peer"
ip link set tdns-node up
ip address add 192.0.2.10/24 dev tdns-node
ip address add 192.0.2.11/24 dev tdns-node
ip -6 address add 2001:db8:31::10/64 dev tdns-node nodad
ip -6 address add 2001:db8:31::11/64 dev tdns-node nodad

nsenter --target "$peer" --net ip link set lo up
nsenter --target "$peer" --net ip link set tdns-peer up
nsenter --target "$peer" --net ip address add 192.0.2.200/24 dev tdns-peer
nsenter --target "$peer" --net ip -6 address add 2001:db8:31::200/64 dev tdns-peer nodad
touch "$record/peer-configured"
wait_for_file "$record/ready"

export TDNS_EGRESS_CERT="$record/cert.pem"
if [[ $mode == --daemon ]]; then
    python3 tools/transport/daemon_egress.py run "$runner" "$record"
elif [[ $mode == --reference ]]; then
    mkdir "$record/trust"
    export SSL_CERT_FILE="$record/cert.pem" SSL_CERT_DIR="$record/trust"
    for phase in rotate restart; do
        "$DOTNET_ROOT/dotnet" "$runner" "$root/.reference/build.json" "$phase" \
            2>"$record/$phase-stderr.log" | tee "$record/$phase.jsonl"
    done
else
    unset TDNS_EGRESS_RESTART
    for phase in rotate restart; do
        if [[ $phase == restart ]]; then
            export TDNS_EGRESS_RESTART=1
        fi
        "$runner" --ignored --exact source_rotation_against_controlled_peer --nocapture \
            2>&1 | tee "$record/$phase.log"
        sed -n '/^{"/p' "$record/$phase.log" >"$record/$phase.jsonl"
    done
fi
