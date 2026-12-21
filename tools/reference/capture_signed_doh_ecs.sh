#!/usr/bin/env bash
# Development-only S05-ECS-001 replay with the pinned reference and synthetic HTTP/2 peer.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
family=4
if [[ $# == 1 && $1 == --ipv6 ]]; then family=6
elif [[ $# != 0 ]]; then echo "usage: $0 [--ipv6]" >&2; exit 2
fi
test -z "$(git status --porcelain -- tools/reference tools/resolver-spike evidence/s05/resolver-validation-ecs*.json)"
export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages" DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
test "$("$DOTNET_ROOT/dotnet" --version)" = 10.0.405
run=$(mktemp -d "$root/.reference/signed-doh-ecs.XXXXXX")
"$DOTNET_ROOT/dotnet" build tools/reference/ResolverValidation/ResolverValidation.csproj -c Release \
  -p:RestoreLockedMode=true -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project" \
  "-p:ReferenceBin=$root/.reference/DnsServer/DnsServerCore/bin/Release" -o "$run/bin"
cargo +1.99.1 build --locked --offline --target-dir target -p tdnsd --features tdns-resolver/fixture-roots
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml \
  --target-dir tools/resolver-spike/target --features validation
export TDNS_STALE_PARENT_NETNS
TDNS_STALE_PARENT_NETNS=$(readlink /proc/self/ns/net)
for repeat in a b; do
    unshare --user --map-root-user --net -- python3 -B tools/reference/replay_signed_doh_ecs.py \
        target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike \
        "$run/bin" "$TDNS_STALE_PARENT_NETNS" "$family" > "$run/$repeat.json"
done
python3 -B tools/reference/signed_doh_ecs_record.py "$run/a.json" "$run/b.json" > "$run/comparison.json"
printf '%s\n' "$run/comparison.json"
