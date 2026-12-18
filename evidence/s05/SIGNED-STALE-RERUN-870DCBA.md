# S05 signed-stale daemon rerun at `870dcba`

18 December 2026. `git fetch origin` confirmed local `dev` and `origin/dev`
at `870dcba11da2ea0659af7433f60b44b748c3ee90` before the builds and
each replay. `origin/plan` remained at
`d03cbadf3945341dbd0dcaab774b377c88fa23fb`. No production `crates/`
source differs from the later [integrated candidate source](INTEGRATION-2026-12-18-98FFF65.md)
at `98fff65`. The working tree held only documentation and a comparator
hardening edit; the replayed Rust binaries came from committed source.

Rust was `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, with locked offline
builds. `Cargo.lock` SHA-256 was
`a0cb4d0a59a996e83f03019bd468c72c4beb2fddb3be0fb31827f6e7055c6934`.
The fixture-root daemon SHA-256 was
`3421fa50d3b6152eed74d02c5f711b6f61fec072f9253ec9b9a9ebbf6befefae`;
the validation peer SHA-256 was
`2c9925a71d01cd84097b9420fa77ec53efabd2ea38d83995cda198d7fd8cc5a0`.

Two separate user/network namespace processes used only controlled loopback
peers. Each completed the full `replay_daemon_dnssec.py` matrix: 33 paired
daemon cases, 40 signed-stale phase observations, and four extended cases.
Both exited zero. Their ignored raw logs are
`.reference/resolver-signed-stale-expiry-runs/current.52IOgF/pass-{1,2}.log`;
both have SHA-256
`ccb9ffca27cf8ab6cefca7748c3fe81c04771b7b5cf7df23286e0c8cb727f266`.
The replay consumes the previously frozen original reference reports and
requires the intentional signed-expiry answer difference. This is a current
candidate replay, not a new original capture or compatibility approval.

The first wrapper attempt, preserved under ignored `current.6g0c6p/`,
failed before the replay because `sysctl` was unavailable in the namespace.
A later wrapper returned nonzero after its first successful replay because
its optional log search looked for the wrong label; that replay's log is the
first passing log above. The corrected second wrapper completed and the
count check found 40 `stale_` observations and 33 `Paired daemon` lines.
Neither wrapper error is counted as a behavioral failure or concealed.

## Reproduction

From a checkout of `870dcba`, verify `origin/dev` before each group and run:

```sh
set -euo pipefail
git fetch origin
test "$(git rev-parse HEAD)" = "$(git rev-parse origin/dev)"
cargo +1.99.1 build --locked --offline -p tdnsd --features tdns-resolver/fixture-roots
cargo +1.99.1 build --locked --offline --manifest-path tools/resolver-spike/Cargo.toml --features validation
mkdir -p .reference/resolver-signed-stale-expiry-runs
record=$(mktemp -d .reference/resolver-signed-stale-expiry-runs/replay.XXXXXX)
outer=$(readlink /proc/self/ns/net)
for pass in 1 2; do
  git fetch origin
  test "$(git rev-parse HEAD)" = "$(git rev-parse origin/dev)"
  timeout 110 unshare --user --map-root-user --net -- sh -ec \
    'ip link set lo up; printf 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start; python3 -Bu tools/reference/replay_daemon_dnssec.py target/debug/tdnsd tools/resolver-spike/target/debug/tdns-resolver-spike "$1"' sh "$outer" \
    > "$record/pass-$pass.log" 2>&1
done
sha256sum "$record"/pass-{1,2}.log
rg -c '^stale_' "$record"/pass-{1,2}.log
rg -c '^Paired daemon' "$record"/pass-{1,2}.log
```

The original signed-expiry capture is confined to the directly covered
signed A schedule. Q027 still needs individual adjudication of expired
RRSIG/AD, the retry upper bound, and TTL-zero response and retained state.
This focused rerun does not complete S05/S06 integrated acceptance or begin
S07.
