#!/bin/sh
# Build the isolated in-place receiver without changing the historical adapters.
set -eu
cd "$(dirname "$0")/../.."
test -z "${RUSTFLAGS:-}${CARGO_ENCODED_RUSTFLAGS:-}${RUSTC_WRAPPER:-}" || exit 1
dir=.reference/udp-compact
mkdir -p .reference
mkdir "$dir"
cp -R tools/transport/udp-reply-trial "$dir/adapter"
cp tools/transport/udp_waitone.rs "$dir/adapter/src/waitone.rs"
cp tools/transport/udp_poll.rs "$dir/adapter/src/poll.rs"
cp tools/transport/udp_shards.rs "$dir/adapter/src/shards.rs"
cp tools/transport/udp_compact.rs "$dir/adapter/src/compact.rs"
for kind in waitone poll poll_queue shards compact; do
    patch --batch --fuzz=0 -p1 -d "$dir/adapter" < "tools/transport/udp_$kind.patch"
done
export CARGO_TARGET_DIR="$PWD/$dir/target" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0
for action in test build; do
    cargo +1.99.1 "$action" --manifest-path "$dir/adapter/Cargo.toml" --release --locked --offline
done
cp "$CARGO_TARGET_DIR/release/udp-reply-trial" "$dir/"
sha256sum "$dir/adapter/src/main.rs" "$dir/adapter/src/compact.rs" "$dir/udp-reply-trial"
