#!/usr/bin/env bash
# Capture the original server's client reply path or live stale refresh behavior.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
test "$#" -le 1
case "${1:-}" in
    '') fixture=resolver-reply; comparator=compare_resolver_reply; mode=() ;;
    --stale) fixture=resolver-stale; comparator=compare_resolver_stale; mode=(--stale) ;;
    --stale-referral) fixture=resolver-stale-referral; comparator=compare_resolver_stale_referral; mode=(--stale-referral) ;;
    --stale-zero-ttl) fixture=resolver-stale-zero-ttl; comparator=compare_resolver_stale_zero_ttl; mode=(--stale-zero-ttl) ;;
    --failure) fixture=resolver-failure; comparator=compare_resolver_failure; mode=(--failure) ;;
    --timeout) fixture=resolver-timeout; comparator=compare_resolver_timeout; mode=(--timeout) ;;
    --timeout-fallback) fixture=resolver-timeout-fallback; comparator=compare_resolver_timeout_fallback; mode=(--timeout-fallback) ;;
    --timeout-fallback-concurrent) fixture=resolver-timeout-fallback-concurrent; comparator=compare_resolver_timeout_fallback_concurrent; mode=(--timeout-fallback-concurrent) ;;
    --stale-sharing) fixture=resolver-stale-sharing; comparator=compare_resolver_stale_sharing; mode=(--stale-sharing) ;;
    --stale-sharing-ineligible) fixture=resolver-stale-sharing-ineligible; comparator=compare_resolver_stale_sharing; mode=(--stale-sharing-ineligible) ;;
    --sharing) fixture=resolver-sharing; comparator=compare_resolver_sharing; mode=(--sharing) ;;
    --sharing-dot) fixture=resolver-sharing-dot; comparator=compare_resolver_sharing; mode=(--sharing-dot) ;;
    --sharing-doh2) fixture=resolver-sharing-doh2; comparator=compare_resolver_sharing; mode=(--sharing-doh2) ;;
    --all-expired) fixture=resolver-all-expired; comparator=compare_resolver_sharing; mode=(--all-expired) ;;
    --all-expired-recovery) fixture=resolver-all-expired-recovery; comparator=compare_resolver_sharing; mode=(--all-expired-recovery) ;;
    --disconnect) fixture=resolver-disconnect; comparator=compare_resolver_disconnect; mode=(--disconnect) ;;
    --shared-disconnect) fixture=resolver-shared-disconnect; comparator=compare_resolver_disconnect; mode=(--shared-disconnect) ;;
    --shared-disconnect-dot) fixture=resolver-shared-disconnect-dot; comparator=compare_resolver_disconnect; mode=(--shared-disconnect-dot) ;;
    --admission) fixture=resolver-admission; comparator=compare_resolver_admission; mode=(--admission) ;;
    --ecs) fixture=resolver-ecs; comparator=compare_resolver_ecs; mode=(--ecs) ;;
    --ecs-zero-coexist) fixture=resolver-ecs-zero-coexist; comparator=compare_resolver_ecs_zero_coexist; mode=(--ecs) ;;
    --ecs-zero-coexist-wire) fixture=resolver-ecs-zero-coexist-wire; comparator=compare_resolver_ecs_zero_coexist_wire; mode=(--ecs-zero-coexist-wire) ;;
    --ecs-chronological) fixture=resolver-ecs-chronological; comparator=compare_resolver_ecs_chronological; mode=(--ecs-chronological) ;;
    --ecs-wire) fixture=resolver-ecs-wire; input_fixture=resolver-ecs; comparator=compare_resolver_ecs_wire; mode=(--ecs-wire) ;;
    --ecs-expiry) fixture=resolver-ecs-expiry; comparator=compare_resolver_ecs_expiry; mode=(--ecs-expiry) ;;
    --ecs-expiry-wire) fixture=resolver-ecs-expiry-wire; comparator=compare_resolver_ecs_expiry_wire; mode=(--ecs-expiry-wire) ;;
    --ecs-views) fixture=resolver-ecs-views; comparator=compare_resolver_ecs_views; mode=(--ecs-views) ;;
    --ecs-special) fixture=resolver-ecs-special; comparator=compare_resolver_ecs_special; mode=(--ecs-special) ;;
    --ecs-special-wire) fixture=resolver-ecs-special-wire; comparator=compare_resolver_ecs_special_wire; mode=(--ecs-special-wire) ;;
    --ecs-cap-wire) fixture=resolver-ecs-cap-wire; comparator=compare_resolver_ecs_cap_wire; mode=(--ecs-cap-wire) ;;
    --ecs-max-source-wire) fixture=resolver-ecs-max-source-wire; comparator=compare_resolver_ecs_cap_wire; mode=(--ecs-cap-wire) ;;
    --ecs-zero-wire) fixture=resolver-ecs-zero-wire; comparator=compare_resolver_ecs_zero_wire; mode=(--ecs-cap-wire) ;;
    --ecs-v6-cap-wire) fixture=resolver-ecs-v6-cap-wire; comparator=compare_resolver_ecs_v6_cap_wire; mode=(--ecs-cap-wire) ;;
    --ecs-overlap-live) fixture=resolver-ecs-overlap-live; comparator=compare_resolver_ecs_overlap_live; mode=(--ecs-overlap-live) ;;
    --ecs-stale-zero-ttl) fixture=resolver-ecs-stale-zero-ttl; comparator=compare_resolver_ecs_stale_zero_ttl; mode=(--ecs-overlap-live) ;;
    --ecs-overlap-concurrent) fixture=resolver-ecs-overlap-concurrent; comparator=compare_resolver_ecs_overlap_concurrent; mode=(--ecs-overlap-concurrent) ;;
    --ecs-v6-overlap-concurrent) fixture=resolver-ecs-v6-overlap-concurrent; comparator=compare_resolver_ecs_overlap_concurrent; mode=(--ecs-overlap-concurrent) ;;
    --ecs-overlap-reverse) fixture=resolver-ecs-overlap-reverse; comparator=compare_resolver_ecs_overlap_reverse; mode=(--ecs-overlap-live) ;;
    --ecs-overlap-expiry) fixture=resolver-ecs-overlap-expiry; comparator=compare_resolver_ecs_overlap_expiry; mode=(--ecs-overlap-expiry) ;;
    --ecs-overlap-narrow-expiry) fixture=resolver-ecs-overlap-narrow-expiry; comparator=compare_resolver_ecs_overlap_narrow_expiry; mode=(--ecs-overlap-narrow-expiry) ;;
    --ecs-v6-overlap-live) fixture=resolver-ecs-v6-overlap-live; comparator=compare_resolver_ecs_overlap_live; mode=(--ecs-v6-overlap-live) ;;
    --ecs-special-covering-live) fixture=resolver-ecs-special-covering-live; comparator=compare_resolver_ecs_overlap_live; mode=(--ecs-special-covering-live) ;;
    --ecs-covering-client) fixture=resolver-ecs-covering-client; comparator=compare_resolver_ecs_covering_client; mode=(--ecs-overlap-live) ;;
    --ecs-v6-covering-client) fixture=resolver-ecs-v6-covering-client; comparator=compare_resolver_ecs_covering_client; mode=(--ecs-overlap-live) ;;
    --ecs-covering-lower) fixture=resolver-ecs-covering-lower; comparator=compare_resolver_ecs_covering_lower; mode=(--ecs-overlap-live) ;;
    --ecs-v6-covering-lower) fixture=resolver-ecs-v6-covering-lower; comparator=compare_resolver_ecs_covering_lower; mode=(--ecs-overlap-live) ;;
    --ecs-v6-stale-covering) fixture=resolver-ecs-v6-stale-covering; comparator=compare_resolver_ecs_v6_stale_covering; mode=(--ecs-overlap-live) ;;
    --ecs-refused) fixture=resolver-ecs-refused; comparator=compare_resolver_ecs_refused; mode=(--ecs-refused) ;;
    --ecs-unsolicited) fixture=resolver-ecs-unsolicited; comparator=compare_resolver_ecs_unsolicited; mode=(--ecs-unsolicited) ;;
    --ecs-unsolicited-tcp) fixture=resolver-ecs-unsolicited-tcp; comparator=compare_resolver_ecs_unsolicited_tcp; mode=(--ecs-unsolicited-tcp) ;;
    --ecs-capped-doh2) fixture=resolver-ecs-capped-doh2; input_fixture=resolver-ecs-capped-dot; comparator=compare_resolver_ecs_capped_dot; mode=(--ecs-capped-doh2) ;;
    --ecs-capped-dot) fixture=resolver-ecs-capped-dot; comparator=compare_resolver_ecs_capped_dot; mode=(--ecs-capped-dot) ;;
    --ecs-unsolicited-dot) fixture=resolver-ecs-unsolicited-dot; comparator=compare_resolver_ecs_unsolicited_dot; mode=(--ecs-unsolicited-dot) ;;
    --ecs-unsolicited-doh2) fixture=resolver-ecs-unsolicited-doh2; comparator=compare_resolver_ecs_unsolicited_doh2; mode=(--ecs-unsolicited-doh2) ;;
    --ecs-unsolicited-doq) fixture=resolver-ecs-unsolicited-doq; comparator=compare_resolver_ecs_unsolicited_doq; mode=(--ecs-unsolicited-doq) ;;
    --cache-admission) fixture=resolver-cache-admission; comparator=compare_resolver_cache_admission; mode=(--cache-admission) ;;
    --doq-reuse) fixture=resolver-doq-reuse; comparator=compare_resolver_pressure_reuse; mode=(--ecs-unsolicited-doq) ;;
    --cache-pressure) fixture=resolver-cache-pressure; comparator=compare_resolver_pressure_reuse; mode=(--cache-admission) ;;
    --cache-maintenance) fixture=resolver-cache-maintenance; comparator=compare_resolver_cache_maintenance; mode=(--cache-maintenance) ;;
    *) printf 'Usage: %s [--stale|--stale-referral|--stale-zero-ttl|--failure|--timeout|--timeout-fallback|--timeout-fallback-concurrent|--stale-sharing|--stale-sharing-ineligible|--sharing|--sharing-dot|--sharing-doh2|--all-expired|--all-expired-recovery|--disconnect|--shared-disconnect|--shared-disconnect-dot|--admission|--ecs|--ecs-zero-coexist|--ecs-zero-coexist-wire|--ecs-chronological|--ecs-wire|--ecs-expiry|--ecs-expiry-wire|--ecs-views|--ecs-special|--ecs-special-wire|--ecs-cap-wire|--ecs-max-source-wire|--ecs-zero-wire|--ecs-v6-cap-wire|--ecs-overlap-live|--ecs-stale-zero-ttl|--ecs-overlap-concurrent|--ecs-v6-overlap-concurrent|--ecs-overlap-expiry|--ecs-overlap-narrow-expiry|--ecs-v6-overlap-live|--ecs-special-covering-live|--ecs-covering-client|--ecs-v6-covering-client|--ecs-covering-lower|--ecs-v6-covering-lower|--ecs-v6-stale-covering|--ecs-refused|--ecs-unsolicited|--ecs-unsolicited-tcp|--ecs-capped-dot|--ecs-capped-doh2|--ecs-unsolicited-dot|--ecs-unsolicited-doh2|--ecs-unsolicited-doq|--cache-admission|--cache-maintenance|--cache-pressure|--doq-reuse]\n' "$0" >&2; exit 2 ;;
esac
if [[ ${1:-} == --ecs-unsolicited-doq || ${1:-} == --doq-reuse ]]; then
    if [[ $(uname -m) != x86_64 ]] || ! grep -q '^VERSION_ID="13"$' /etc/os-release; then
        printf 'The pinned MsQuic package requires Debian 13 x86_64\n' >&2
        exit 2
    fi
    deps="$root/.reference/transport-deps/msquic-2.6.3"
    mkdir -p "$deps"
    package="$deps/libmsquic.deb"
    if [[ ! -f $package ]]; then
        curl -fsSL --retry 2 -o "$deps/libmsquic.download" \
            https://packages.microsoft.com/debian/13/prod/pool/main/libm/libmsquic/libmsquic_2.6.3_amd64.deb
        mv "$deps/libmsquic.download" "$package"
    fi
    printf '%s  %s\n' ec8fbb2509a751d2608f2262e3be78b52139767b35c3cf6a6ce0d08d55de6f60 "$package" | sha256sum --check
    dpkg-deb -x "$package" "$deps/root"
    export LD_LIBRARY_PATH="$deps/root/usr/lib/x86_64-linux-gnu"
fi
mkdir -p ".reference/$fixture-runs"
record=$(mktemp -d "$root/.reference/$fixture-runs/run.XXXXXX")
printf 'Recursive reply capture directory %s\n' "$record"

export DOTNET_ROOT="$root/.reference/dotnet" DOTNET_CLI_HOME="$root/.reference/cli"
export NUGET_PACKAGES="$root/.reference/packages"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
dotnet="$DOTNET_ROOT/dotnet"
test "$("$dotnet" --version)" = 10.0.405
test "$(git -C .reference/TechnitiumLibrary rev-parse HEAD)" = e977ca5c56e0eda080b17fcd6eb4291c108be7db
test "$(git -C .reference/DnsServer rev-parse HEAD)" = 9c16176002f17d88a255180d2668169411dc39e7

if [[ ${1:-} == --ecs-capped-dot || ${1:-} == --ecs-capped-doh2 ]]; then
    capture_sources=(tools/reference/ResolverReply tools/reference/capture_resolver_reply.sh
        tools/reference/compare_resolver_ecs_capped_dot.py "evidence/s05/${input_fixture:-$fixture}-inputs.json")
    test -z "$(git status --porcelain -- "${capture_sources[@]}")"
    git rev-parse HEAD > "$record/source-commit"
fi

"$dotnet" build tools/reference/ResolverReply/ResolverReply.csproj -c Release -p:RestoreLockedMode=true \
    -p:Deterministic=true -p:EnableSourceLink=false "-p:PathMap=$root=/_/project" \
    -p:ReferenceBin="$root/.reference/DnsServer/DnsServerCore/bin/Release" \
    -o "$record/bin" > "$record/build.log" 2>&1
test ! -e "$record/bin/Microsoft.Bcl.Cryptography.dll"
if [[ ${1:-} == --timeout-fallback-concurrent ]]; then
    python3 -B tools/reference/compare_resolver_timeout_fallback_concurrent.py \
        --source-identity "$record/bin/ResolverReply.dll" \
        > "$record/source-provenance.json"
fi
if [[ ${1:-} == --stale-referral ]]; then
    python3 - "$record" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

root = Path.cwd()
run = Path(sys.argv[1])
sources = [
    'tools/reference/capture_resolver_reply.sh',
    'tools/reference/ResolverReply/ResolverReply.csproj',
    'tools/reference/ResolverReply/Program.cs',
    'tools/reference/ResolverReply/ResolverStaleReferral.cs',
    'tools/reference/compare_resolver_stale_referral.py',
    'evidence/s05/resolver-stale-referral-inputs.json',
]
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


record = {
    'source_sha256': {source: digest(root / source) for source in sources},
    'runner_sha256': digest(run / 'bin/ResolverReply.dll'),
}
(run / 'source-provenance.json').write_text(json.dumps(record, indent=2) + '\n')
PY
fi

manifest="$root/evidence/s00/review-2026-12-15/reproduction.json"
core="$root/evidence/s04/core-wire-reference.json"
inputs="$root/evidence/s05/${input_fixture:-$fixture}-inputs.json"
outer_ns=$(readlink /proc/self/ns/net)
ns_setup='ip link set lo up'
if [[ ${1:-} == --ecs-covering-client || ${1:-} == --ecs-covering-lower ]]; then
    ns_setup+='; ip address add 198.51.100.8/32 dev lo; ip address add 198.51.100.200/32 dev lo'
fi
if [[ ${1:-} == --ecs-v6-covering-client || ${1:-} == --ecs-v6-covering-lower || ${1:-} == --ecs-v6-stale-covering ]]; then
    ns_setup+='; ip -6 address add 2001:db8:1:100::8/128 dev lo; ip -6 address add 2001:db8:1:180::8/128 dev lo'
fi
if [[ ${1:-} == --sharing-dot || ${1:-} == --sharing-doh2 || ${1:-} == --shared-disconnect-dot || ${1:-} == --ecs-capped-dot || ${1:-} == --ecs-capped-doh2 || ${1:-} == --ecs-unsolicited-dot || ${1:-} == --ecs-unsolicited-doh2 || ${1:-} == --ecs-unsolicited-doq || ${1:-} == --doq-reuse ]]; then
    trap 'rm -f -- "$record/local.key" "$record/config-a/server.pfx" "$record/config-b/server.pfx"' EXIT
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -addext basicConstraints=critical,CA:FALSE \
        -addext extendedKeyUsage=serverAuth -keyout "$record/local.key" -out "$record/local.crt" \
        >"$record/cert.log" 2>&1
    export SSL_CERT_FILE="$record/local.crt"
    mkdir "$record/trust"
    export SSL_CERT_DIR="$record/trust"
    for capture in a b; do
        mkdir -p "$record/config-$capture"
        openssl pkcs12 -export -in "$record/local.crt" -inkey "$record/local.key" \
            -out "$record/config-$capture/server.pfx" -passout pass:disposable
    done
fi
runner=("$dotnet")
if [[ ${1:-} == --admission ]]; then
    cpu=$(awk '/Cpus_allowed_list:/ {split($2, cores, /[,-]/); print cores[1]}' /proc/self/status)
    test -n "$cpu"
    runner=(taskset -c "$cpu" "$dotnet")
fi
for capture in a b; do
    mkdir -p "$record/config-$capture"
    trial_timeout=24
    if [[ ${1:-} == --stale-referral ]]; then trial_timeout=35; fi
    if [[ ${1:-} == --failure || ${1:-} == --timeout || ${1:-} == --timeout-fallback || ${1:-} == --timeout-fallback-concurrent ]]; then trial_timeout=35; fi
    timeout "$trial_timeout" unshare --user --map-root-user --net -- sh -ec "$ns_setup; exec \"\$@\"" resolver-reply \
        "${runner[@]}" "$record/bin/ResolverReply.dll" "$outer_ns" "$manifest" "$core" "$inputs" "$record/config-$capture" "${mode[@]}" \
        > "$record/reference-$capture.jsonl" 2> "$record/reference-$capture.stderr"
done
if [[ ${1:-} == --ecs-capped-dot || ${1:-} == --ecs-capped-doh2 ]]; then
    test "$(git rev-parse HEAD)" = "$(cat "$record/source-commit")"
    test -z "$(git status --porcelain -- "${capture_sources[@]}")"
fi
args=("$record" "$inputs")
if [[ ${1:-} == --ecs-capped-doh2 ]]; then args+=(--doh); fi
python3 "tools/reference/$comparator.py" "${args[@]}"
