#!/usr/bin/env bash
# Development-only S05-ECS-001 replay with the pinned reference and synthetic HTTP/2 peer.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
family=4
if [[ ${1:-} == --ipv6 ]]; then family=6; shift; fi
transport_family=4
if [[ ${1:-} == --ipv6-transport ]]; then transport_family=6; shift; fi
stock=
if [[ $# == 2 && $1 == --observe-cache ]]; then stock=$(realpath -e "$2"); shift 2; fi
if [[ $# != 0 ]]; then echo "usage: $0 [--ipv6] [--ipv6-transport] [--observe-cache STOCK_RECORD]" >&2; exit 2; fi
test -z "$(git status --porcelain -- tools/reference tools/resolver-spike evidence/s05/resolver-validation-ecs*.json)"
export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages" DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
test "$("$DOTNET_ROOT/dotnet" --version)" = 10.0.405
run=$(mktemp -d "$root/.reference/signed-doh-ecs.XXXXXX")
"$DOTNET_ROOT/dotnet" build tools/reference/ResolverValidation/ResolverValidation.csproj -c Release \
  -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project" \
  "-p:ReferenceBin=$root/.reference/DnsServer/DnsServerCore/bin/Release" -o "$run/bin"
if [[ -n $stock ]]; then
    git worktree add --detach "$run/source" HEAD
    trap 'git worktree remove --force "$run/source"' EXIT
    python3 -B tools/reference/observe_signed_doh_cache.py instrument "$run/source"
    (cd "$run/source" && CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 cargo +1.99.1 build \
        --locked --offline --target-dir target -p tdnsd --features tdns-resolver/fixture-roots)
    daemon="$run/source/target/debug/tdnsd"
else
    cargo +1.99.1 build --locked --offline --target-dir target -p tdnsd --features tdns-resolver/fixture-roots
    daemon=target/debug/tdnsd
fi
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml \
  --target-dir tools/resolver-spike/target --features validation
export TDNS_STALE_PARENT_NETNS
TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
for repeat in a b; do
    unshare --user --map-root-user --net -- python3 -B tools/reference/replay_signed_doh_ecs.py \
        "$daemon" tools/resolver-spike/target/debug/tdns-resolver-spike \
        "$run/bin" "$TDNS_STALE_PARENT_NETNS" "$family" "$transport_family" > "$run/$repeat.json" 2> "$run/$repeat.log" || { cat "$run/$repeat.log" >&2; exit 1; }
done
if [[ -n $stock ]]; then
    python3 -B tools/reference/observe_signed_doh_cache.py record "$run" "$run/source" "$stock" > "$run/comparison.json"
else
    python3 -B tools/reference/signed_doh_ecs_record.py "$run/a.json" "$run/b.json" > "$run/comparison.json"
fi
printf '%s\n' "$run/comparison.json"
