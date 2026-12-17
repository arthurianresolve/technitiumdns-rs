#!/usr/bin/env bash
# Run from a full checkout during a reserved Linux benchmark window.
set -euo pipefail
out=${1:?supply an unused output path for the report}
[[ ! -e "$out" ]]
base=f2cea2a2df0023636a6ef6cf0d9fed6c8e11d721
candidate=$(git rev-parse HEAD)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export RUSTUP_TOOLCHAIN=1.99.1
[[ $(rustc --version) == 'rustc 1.99.1 '* ]]
for version in "$base" "$candidate"; do
    mkdir "$work/$version"
    git archive "$version" Cargo.lock Cargo.toml crates | tar -xf - -C "$work/$version"
    (
        cd "$work/$version"
        export CARGO_TARGET_DIR="$work/$version/target"
        cargo build --release --locked -p tdnsd -p tdns-dnscrypt --features tdnsd/dnscrypt
    )
done
git archive "$candidate" tools/transport/dnscrypt | tar -xf - -C "$work"
tools="$work/tools/transport/dnscrypt"
(
    cd "$tools"
    export GOTOOLCHAIN=go1.27.5
    [[ $(go version) == 'go version go1.27.5 '* ]]
    go build -mod=readonly -o "$work/reference" ./cmd/reference
)
printf 'Reference %s\nCandidate %s\n' "$base" "$candidate"
python3 -B "$tools/paired.py" "$out" --baseline "$work/$base/target/release" \
    --candidate "$work/$candidate/target/release" --driver "$work/reference"
