#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
expected_version=0.23.0
version=$(cargo-audit audit --version)
if [[ ${version##* } != "$expected_version" ]]; then
    printf 'Expected cargo-audit %s, got %s\n' "$expected_version" "$version" >&2
    exit 1
fi

cd "$root"
cargo-audit audit --file Cargo.lock --deny warnings
cargo-audit audit --file fuzz/Cargo.lock --deny warnings
