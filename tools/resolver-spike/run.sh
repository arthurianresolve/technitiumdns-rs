#!/usr/bin/env bash
# Run the optional S05 resolver decision probe with loopback-only peers.
set -euo pipefail

directory=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$directory/../.." && pwd)
target="$directory/target"
baseline="$root/evidence/s05/resolver-spike-observations.json"
features=()
probe=()
case "$#:${1:-}" in
    0:) ;;
    1:--encrypted)
        target="$target/encrypted"
        baseline="$root/evidence/s05/resolver-spike-encrypted.json"
        features=(--features encrypted)
        probe=(--encrypted)
        ;;
    1:--encrypted-cancel)
        target="$target/encrypted"
        baseline="$root/evidence/s05/resolver-spike-encrypted-cancel.json"
        features=(--features encrypted)
        probe=(--encrypted-cancel)
        ;;
    1:--encrypted-reuse)
        target="$target/encrypted"
        baseline="$root/evidence/s05/resolver-spike-encrypted-reuse.json"
        features=(--features encrypted)
        probe=(--encrypted-reuse)
        ;;
    1:--validation)
        target="$target/validation"
        baseline="$root/evidence/s05/resolver-spike-validation.json"
        features=(--features validation)
        probe=(--validation)
        ;;
    1:--prefetch)
        target="$target/validation"
        baseline="$root/evidence/s05/resolver-prefetch-reference.json"
        features=(--features validation)
        probe=(--prefetch)
        compare_clients=compare_resolver_prefetch.py
        ;;
    1:--sharing-clients)
        target="$target/validation"
        baseline="$root/evidence/s05/resolver-sharing-reference.json"
        features=(--features validation)
        probe=(--sharing-clients)
        compare_clients=compare_sharing_clients.py
        ;;
    1:--client-validation)
        target="$target/validation"
        baseline="$root/evidence/s05/resolver-iterative-reference.json"
        features=(--features validation)
        probe=(--client-validation)
        compare_clients=compare_resolver_clients.py
        ;;
    1:--iterative-validation)
        target="$target/validation"
        baseline="$root/evidence/s05/resolver-spike-iterative-validation.json"
        features=(--features validation)
        probe=(--iterative-validation)
        ;;
    1:--forwarded-validation)
        target="$target/validation"
        baseline="$root/evidence/s05/resolver-spike-forwarded-validation.json"
        features=(--features validation)
        probe=(--forwarded-validation)
        ;;
    1:--stale)
        baseline="$root/evidence/s05/resolver-spike-stale.json"
        probe=(--stale)
        ;;
    1:--forwarding-views)
        baseline="$root/evidence/s05/resolver-spike-forwarding-views.json"
        probe=(--forwarding-views)
        ;;
    1:--signed-stale)
        target="$target/validation"
        baseline="$root/evidence/s05/resolver-spike-signed-stale.json"
        features=(--features validation)
        probe=(--signed-stale)
        ;;
    *) printf 'Usage: %s [--encrypted|--encrypted-cancel|--encrypted-reuse|--validation|--client-validation|--sharing-clients|--prefetch|--iterative-validation|--forwarded-validation|--stale|--signed-stale|--forwarding-views]\n' "$0" >&2; exit 2 ;;
esac
mkdir -p "$root/.reference/resolver-spike"
record=$(mktemp -d "$root/.reference/resolver-spike/run.XXXXXX")
printf 'Resolver decision probe directory %s\n' "$record"

cargo +1.99.1 build --locked --offline --manifest-path "$directory/Cargo.toml" --target-dir "$target" "${features[@]}" \
    >"$record/build.stdout" 2>"$record/build.stderr"
binary="$target/debug/tdns-resolver-spike"
git -C "$root" rev-parse HEAD >"$record/commit.txt"
git -C "$root" status --short >"$record/worktree.txt"
rustc +1.99.1 -vV >"$record/rustc.txt"
shopt -s globstar
sha256sum "$directory/Cargo.toml" "$directory/Cargo.lock" "$directory/run.sh" "$directory/src/"**/*.rs \
    "$root/evidence/s05/resolver-stale-inputs.json" "$root/evidence/s05/resolver-stale-reference.json" \
    "$root/evidence/s05/resolver-signed-stale-inputs.json" "$root/evidence/s05/resolver-signed-stale-reference.json" \
    "$root/evidence/s05/resolver-views-inputs.json" "$root/evidence/s05/resolver-views-reference.json" \
    "$root/evidence/s05/resolver-iterative-inputs.json" "$root/evidence/s05/resolver-validation-inputs.json" \
    "$root/evidence/s05/resolver-validation-reference.json" "$root/evidence/s05/resolver-spike-forwarded-validation.json" \
    "$root/evidence/s05/resolver-prefetch-inputs.json" "$root/tools/reference/compare_resolver_prefetch.py" \
    "$root/evidence/s05/resolver-sharing-inputs.json" "$root/evidence/s05/resolver-disconnect-inputs.json" \
    "$root/evidence/s05/resolver-disconnect-reference.json" "$root/tools/reference/compare_sharing_clients.py" \
    "$root/tools/reference/compare_resolver_clients.py" "$binary" "$baseline" >"$record/sha256.txt"
outer_ns=$(readlink /proc/self/ns/net)
for trial in a b; do
    coordination=()
    if [[ ${1:-} == --signed-stale ]]; then
        mkdir "$record/$trial"
        coordination=("$record/$trial")
    fi
    timeout 20 unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; exec "$@"' \
        sh "$binary" "$outer_ns" "${probe[@]}" "${coordination[@]}" >"$record/observations-$trial.json" 2>"$record/run-$trial.stderr"
done
sha256sum --status --check "$record/sha256.txt"
if [[ -n ${compare_clients:-} ]]; then
    # Fresh keys produce different signatures. Decode each wire run independently.
    for trial in a b; do
        python3 -B "$root/tools/reference/$compare_clients" "$record/observations-$trial.json"
    done
    exit 0
fi
diff -u "$record/observations-a.json" "$record/observations-b.json"
diff -u "$baseline" "$record/observations-a.json"
printf 'Two isolated runs reproduced the recorded adapter observations.\n'
