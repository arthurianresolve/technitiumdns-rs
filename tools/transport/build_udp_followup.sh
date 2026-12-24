#!/bin/sh
# Build the isolated Linux adapter without modifying the historical trial.
set -eu
cd "$(dirname "$0")/../.."
case "${1:-}" in
    queue|adaptive|waitone) kind=$1 ;;
    *) echo "usage: $0 queue|adaptive|waitone" >&2; exit 2 ;;
esac
test -z "${RUSTFLAGS:-}${CARGO_ENCODED_RUSTFLAGS:-}${RUSTC_WRAPPER:-}" || {
    echo 'Unexpected compiler flags or wrapper' >&2
    exit 1
}
dir=".reference/udp-$kind"
mkdir -p .reference
mkdir "$dir"
cp -R tools/transport/udp-reply-trial "$dir/adapter"
patch --batch --fuzz=0 -p1 -d "$dir/adapter" < "tools/transport/udp_$kind.patch"
export CARGO_TARGET_DIR="$PWD/$dir/target" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0
for action in test build; do
    cargo +1.99.1 "$action" --manifest-path "$dir/adapter/Cargo.toml" --release --locked --offline
done
cp "$CARGO_TARGET_DIR/release/udp-reply-trial" "$dir/"
sha256sum "$dir/adapter/src/main.rs" "$dir/udp-reply-trial"
