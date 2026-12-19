#!/usr/bin/env bash
# Run only on a disposable checkout of a trusted candidate in Linux CI.
# Feed the existing comparators two observations each. Emit only normalized JSON.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
root=$(pwd)
outer=$(readlink /proc/self/ns/net)
out=$(mktemp -d)
binary=target/debug/tdnsd
peer=tools/resolver-spike/target/debug/tdns-resolver-spike
publish_report() {
    local file=$1
    python3 -m json.tool "$file" >/dev/null
    sha256sum "$file"
    gzip -nc "$file" | base64 -w 1024 | sed "s|^|normalized:$file:|"
}
isolated() {
    local name=$1
    shift
    timeout 110 sudo unshare --net -- sh -ec '
      ip link set lo up
      sysctl -qw net.ipv4.ip_unprivileged_port_start=0
      case "$1" in
        ecs_benchmark_*)
          for addr in 198.18.0.31 198.18.0.32 198.19.0.33; do
            ip address add "$addr/32" dev lo
          done ;;
      esac
      uid=$2 gid=$3 home=$4 path=$5
      shift 5
      exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs \
        --bounding-set=-all,+net_admin --inh-caps=+net_admin --ambient-caps=+net_admin \
        env HOME="$home" PATH="$path" "$@"
    ' sh "$name" "$(id -u)" "$(id -g)" "$HOME" "$PATH" "$@"
}
native() {
    local name=$1 prefix=$2 namespace=$3 pair=$4
    local script=tools/reference/replay_native_$name.py
    local base=evidence/s05/resolver-$prefix
    local a=$base-a.json b=$base-b.json report file
    echo "Capturing $name"
    mkdir -p ".reference/native-${name//_/-}-runs"
    for file in "$a" "$b"; do
        report=$(isolated "$name" "TDNS_${namespace}_PARENT_NETNS=$outer" TDNS_STALE_CNAME_PHASE=post_fix python3 -B "$script" "$binary")
        [[ $report == "$root"/.reference/*/comparison.json ]]
        cp "$report" "$file"
    done
    python3 -B "$script" --compare "$a" "$b" > "$out/$name.json"
    publish_report "$a"
    publish_report "$b"
    if [[ $pair != none ]]; then
        cp "$out/$name.json" "evidence/s05/resolver-$pair.json"
        publish_report "evidence/s05/resolver-$pair.json"
    fi
}
if [[ $1 == native ]]; then
    failures=()
    while read -r name prefix namespace pair; do
        set +e
        (set -e; native "$name" "$prefix" "$namespace" "$pair")
        status=$?
        set -e
        if (( status )); then failures+=("$name"); fi
    done <<'PAIRS'
negative_malformed negative-malformed-daemon-current NATIVE_NEG none
positive_ede positive-ede-native POS_EDE none
stale_broad_fallback stale-broad-fallback-native-current BROAD stale-broad-fallback-native-current-pair
ecs_zero_boundaries ecs-zero-boundaries-native-candidate ECS none
ecs_private ecs-private-daemon-candidate ECS none
ecs_benchmark_source ecs-benchmark-source-native-candidate ECS none
ecs_benchmark_distinct ecs-benchmark-distinct-native ECS ecs-benchmark-distinct-native-pair
stale_cname_scope stale-cname-scope-native-post-fix STALE_CNAME none
cname_negative cname-negative-native-corrected CNAME cname-negative-native-corrected-pair
tc_incomplete tc-incomplete-native TC tc-incomplete-native-pair
udp_late udp-late-native LATE udp-late-native-pair
stale_zero_ttl stale-zero-ttl-daemon-current STALE none
ecs_stale_zero_ttl ecs-stale-zero-ttl-daemon-candidate SCOPED none
waiter_cap waiter-cap-native NATIVE_WAITER waiter-cap-native-pair
stale_referral stale-referral-daemon-current STALE none
timeout_fallback timeout-fallback-native-candidate TIMEOUT_FALLBACK timeout-fallback-native-comparison
view_atomic view-atomic-native-candidate VIEW none
ecs_v6_cap ecs-v6-cap-native-candidate ECS none
multi_ede_bound multi-ede-bound-native MULTI_EDE multi-ede-bound-native-pair
PAIRS
    if (( ${#failures[@]} )); then echo "Failed: ${failures[*]}"; exit 1; fi
elif [[ $1 == signed ]]; then
    for part in a b; do
        file=evidence/s05/resolver-iterative-unsolicited-ecs-candidate-$part.json
        isolated signed python3 -B tools/reference/replay_iterative_unsolicited_ecs.py "$binary" "$peer" "$outer" "$file"
        isolated signed python3 -B tools/reference/replay_daemon_negative_proof.py "$binary" "$peer" "$outer" "$out/$part.json"
    done
    files=(evidence/s05/resolver-iterative-unsolicited-ecs-candidate-{a,b}.json)
    python3 -B tools/reference/check_iterative_ecs_candidate.py --compare "${files[@]}"
    for file in "${files[@]}"; do publish_report "$file"; done
python3 -B - "$out" "$binary" "$peer" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, 'tools/reference')
from compare_resolver_negative_candidate import SOURCES

record, daemon_binary, peer_binary = map(Path, sys.argv[1:])
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

build = {
    'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
    'source_sha256': {path: sha(path) for path in SOURCES},
    'rustc_version': subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
    'cargo_lock_sha256': sha('Cargo.lock'),
    'daemon_sha256': sha(daemon_binary),
    'peer_sha256': sha(peer_binary),
    'ordinary_input_sha256': sha('evidence/s05/resolver-negative-proof-inputs.json'),
    'ordinary_reference_sha256': sha('evidence/s05/resolver-negative-proof-reference.json'),
    'semantic_input_sha256': sha('evidence/s05/resolver-negative-semantic-inputs.json'),
    'semantic_reference_sha256': sha('evidence/s05/resolver-negative-semantic-reference.json'),
}
(record / 'provenance.json').write_text(json.dumps(build, indent=2) + '\n')
PY
    python3 -B tools/reference/compare_resolver_negative_candidate.py "$out" "$binary" "$peer"
    cp "$out/comparison.json" evidence/s05/resolver-negative-daemon-candidate-dot.json
    publish_report evidence/s05/resolver-negative-daemon-candidate-dot.json
else
    exit 2
fi
