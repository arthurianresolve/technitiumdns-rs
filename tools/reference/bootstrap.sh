#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p .reference
for name in TechnitiumLibrary DnsServer; do
  case "$name" in
    TechnitiumLibrary) pin=e977ca5c56e0eda080b17fcd6eb4291c108be7db ;;
    DnsServer) pin=9c16176002f17d88a255180d2668169411dc39e7 ;;
  esac
  if [[ ! -e ".reference/$name" ]]; then
    git clone "https://github.com/TechnitiumSoftware/$name.git" ".reference/$name"
    git -C ".reference/$name" checkout --detach "$pin"
  fi
  test "$(git -C ".reference/$name" rev-parse HEAD)" = "$pin"
  git -C ".reference/$name" diff --exit-code HEAD --
done
if [[ ! -x .reference/dotnet/dotnet ]]; then
  curl -fsSL https://dot.net/v1/dotnet-install.sh -o .reference/dotnet-install.sh
  bash .reference/dotnet-install.sh --version 10.0.405 --install-dir "$PWD/.reference/dotnet" --no-path
fi
test "$(.reference/dotnet/dotnet --version)" = 10.0.405
python3 tools/reference/s00.py
