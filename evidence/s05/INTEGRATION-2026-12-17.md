# S05/S06 local integration observation, 17 December 2026

This verifies the local merge of `origin/dev` at `37fcb89c34c5f97bca20c0237bd29054acc1c40d`
with local resolver changes through `19f3bd910e1691a255cfbfdcd466f81b162ba75a`.
It is **not** a slice acceptance review. The [S05 review](EXIT.md) applies
to `db98a32`; the [S06 review](../s06/EXIT.md) applies to `f4fb8c8`.
The newer remote DNSCrypt commits through `f2cea2a` are outside this merge.

The combined S05 input/reference glob has SHA-256
`d5a887a9f537b7971a1b994583b8310717c4e2d38ad3122cc55a5061dde9a50d`.
The S06 evidence files retain their reviewed digest
`036612f56da6b2479fcfc4fccc078df4525af25fc25ffde3c1fb3f42c4b3b086`.
The merged `Cargo.lock` and resolver trial lock have SHA-256
`2ae3f404eef9238ea8c4bd198506be8b8727c6ea81d39b7b9c9e3242634c25a5`
and `ec1e87972457b287457fdeeba8d246074d4e351e0adb49330b6bc0297c906c14`.
These are new integration identities, not replacements for the historical
digests in either acceptance record.

## Observed checks

Run from the repository root with Rust 1.99.1 and offline dependencies:

```sh
cargo +1.99.1 build --workspace --locked --offline
cargo +1.99.1 test --workspace --offline
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 test --manifest-path tools/resolver-spike/Cargo.toml --features validation --offline
cargo +1.99.1 clippy --manifest-path tools/resolver-spike/Cargo.toml --all-targets --features validation --offline -- -D warnings
bash tools/resolver-spike/run.sh --production-cache
bash tools/resolver-spike/run.sh --production-cache-expiry
python3 -B tools/check_api_plan.py
python3 -B tools/reference/verify_evidence.py
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; exec "$@"' sh bash tools/reference/replay_native.sh
unshare --user --map-root-user --net -- sh -ec 'ip link set lo up; exec "$@"' sh bash tools/reference/replay_zones.sh
bash tools/reference/replay_decode.sh
```

All listed commands passed. The Python evidence verifier reported 132 passing
tests. The native replay matched both passes of routes, referrals, admission,
local authority, view isolation and forwarding. Zone publication and delegation
matched twice. The decoder replay matched eight reference observations and
rejected three incomplete work traces. The initial native replay invocation
outside a private namespace failed its environment precondition; the listed
namespace invocation passed. The first merged evidence verifier run rejected
the iterative DNSSEC comparison projection because the original iterative
capture does not carry `dnssec_ok`; the corrected comparator passed. Both
failed observations are retained under the ignored `.reference/` directory.

The merged candidate still needs a reviewed S05/S06 acceptance record. The
local resolver cache changes and native authority path must be evaluated
together; a passing replay alone does not close that review.
