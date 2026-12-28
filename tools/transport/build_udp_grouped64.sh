#!/bin/sh
# Build the grouped adapter from the 48-queue tree with only COUNT changed.
set -eu
cd "$(dirname "$0")/../.."
test -z "${RUSTFLAGS:-}${CARGO_ENCODED_RUSTFLAGS:-}${RUSTC_WRAPPER:-}" || exit 1
dir=.reference/udp-grouped64
mkdir "$dir"
cp -R .reference/udp-compact/adapter "$dir/adapter"
src="$dir/adapter/src/shards.rs"
grep -Fxq 'pub(super) const COUNT: usize = 48;' "$src"
sed -i 's/^pub(super) const COUNT: usize = 48;$/pub(super) const COUNT: usize = 64;/' "$src"
export CARGO_TARGET_DIR="$PWD/$dir/target" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0
for action in test build; do
    cargo +1.99.1 "$action" --manifest-path "$dir/adapter/Cargo.toml" --release --locked --offline
done
cp "$CARGO_TARGET_DIR/release/udp-reply-trial" "$dir/"
sha256sum "$dir/udp-reply-trial"
