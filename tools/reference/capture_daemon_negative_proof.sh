#!/usr/bin/env bash
# Capture typed Rust signed-negative daemon outcomes in two isolated processes.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
git fetch origin
git merge-base --is-ancestor origin/dev HEAD

mapfile -t source_paths < <(PYTHONPATH="$root/tools/reference" python3 -B - <<'PY'
from compare_resolver_negative_candidate import SOURCES
print(*SOURCES, sep='\n')
PY
)
git ls-files --error-unmatch -- "${source_paths[@]}" >/dev/null
git diff --quiet HEAD -- "${source_paths[@]}"
source_commit=$(git rev-parse HEAD)

mkdir -p .reference/negative-candidate-runs
record=$(mktemp -d "$root/.reference/negative-candidate-runs/run.XXXXXX")
printf 'Signed-negative Rust candidate directory: %s\n' "$record"
target_dir="$record/target"
daemon_binary="$target_dir/debug/tdnsd"
peer_binary="$target_dir/debug/tdns-resolver-spike"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
printf 'CARGO_PROFILE_DEV_DEBUG=%s\nCARGO_INCREMENTAL=%s\n' \
  "$CARGO_PROFILE_DEV_DEBUG" "$CARGO_INCREMENTAL" > "$record/build-profile.txt"

CARGO_TARGET_DIR="$target_dir" cargo +1.99.1 build --locked --offline -p tdnsd \
  --features tdns-resolver/fixture-roots \
  > "$record/daemon-build.log" 2>&1
CARGO_TARGET_DIR="$target_dir" cargo +1.99.1 build --locked --offline \
  --manifest-path tools/resolver-spike/Cargo.toml \
  --features validation > "$record/peer-build.log" 2>&1
test "$(git rev-parse HEAD)" = "$source_commit"

python3 -B - "$record" "$daemon_binary" "$peer_binary" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, 'tools/reference')
from compare_resolver_negative_candidate import SOURCES
from runtime_source import capture_runtime_source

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
build['runtime_source'] = capture_runtime_source(Path.cwd(), build['source_commit'])
(record / 'provenance.json').write_text(json.dumps(build, indent=2) + '\n')
PY

outer=$(readlink /proc/self/ns/net)
for capture in a b; do
  git fetch origin
  git merge-base --is-ancestor origin/dev HEAD
  test "$(git rev-parse HEAD)" = "$source_commit"
  git diff --quiet HEAD -- "${source_paths[@]}"
  timeout 70 unshare --user --map-root-user --net -- sh -ec '
    ip link set lo up
    python3 -B tools/reference/replay_daemon_negative_proof.py \
      "$3" "$4" \
      "$1" "$2"
  ' sh "$outer" "$record/$capture.json" "$daemon_binary" "$peer_binary" \
    > "$record/$capture.stdout" 2> "$record/$capture.stderr"
  test "$(git rev-parse HEAD)" = "$source_commit"
done
python3 -B tools/reference/compare_resolver_negative_candidate.py \
  "$record" "$daemon_binary" "$peer_binary"
sha256sum "$record/comparison.json"
