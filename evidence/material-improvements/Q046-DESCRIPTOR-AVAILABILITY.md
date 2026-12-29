# Q046 descriptor availability and capture identity

MI-073 / S01-RESOURCE-001, 29 December 2026. Candidate
`c43e137d20f52b4602b500406d45bdb4104cc25d` corrects two evidence-checking
defects. Independent review, upstream-owner accounting, measured decision
coverage and S01 acceptance remain open.

## Reproduced defects

At `881ed37d`, the comparator required `sampler_fd_included=1` even when
both descriptor counts were unavailable. The daemon correctly emits
`sampler_fd_included=unavailable` when sampling fails. The new unavailable
sample regression failed with `expected 1, got 'unavailable'`; its companion
regression showed that unavailable counts with inclusion `1` were incorrectly
accepted. Both now pass. Partial availability, boolean inclusion and a missing
sampler marker remain invalid. An unavailable process sample supplies no
descriptor count and does not change resolver-ownership assertions.

The earlier comparator also accepted arbitrary, distinct strings as network
namespace identities. Replaying a damaged pair with identities `""` and
`"isolated"` returned exit 0 at `881ed37d`. The corrected comparator returns
exit 1 with `isolated candidate network namespace is missing or malformed`.
It requires distinct positive Linux `net:[inode]` identities. This validates
recorded identities; the collection command establishes actual isolation.

The [regressions](../../tools/reference/test_compare_q046_resource_reporting.py)
exercise both corrections, both namespace positions, malformed identities,
namespace reuse and the retained source-identity requirements. The
[comparator](../../tools/reference/compare_q046_resource_reporting.py) adds
three descriptor rejection controls, bringing the candidate total to 34.
No expected DNS response was generated from candidate output.

## Fresh paired observation

Two new processes and two private user/network namespaces executed the
unchanged Rust Q046 integration test, with loopback enabled and the synthetic
root bound only inside each namespace. Both runs passed. The
[comparison at `c43e137d`](https://github.com/arthurianresolve/technitiumdns-rs/blob/05642dfcc232a9ed984cfdcc91a18ec051524b72/evidence/material-improvements/candidate-resource-comparison.json) retains all 13 configured
field mappings, checks the iterative lifecycle, and rejects 34 candidate plus
14 original controls. The original observation and its digests are unchanged.
The candidate's 2,900 ms iterative deadline still differs from the original's
10,000 ms deadline. Query-count and warm-iterative observations retain their
candidate-only scope.

The build used locked, offline Rust 1.99.1 on `x86_64-unknown-linux-gnu`, with
default features, `CARGO_INCREMENTAL=0` and `CARGO_PROFILE_DEV_DEBUG=0`:

```sh
cargo +1.99.1 test --locked --offline -p tdnsd \
  --test q046_resource_comparison --no-run
```

It ran in the existing source checkout at `881ed37d`; the correction was
isolated to avoid concurrent evidence edits. `git diff --exit-code 881ed37d
c43e137d -- Cargo.toml Cargo.lock rust-toolchain.toml crates vendor
evidence/material-improvements/original-resource-input.json` confirmed
identical Rust, test, vendor and fixture inputs. The built daemon and test
executable were reused for both captures and their hashes checked before and
after each run. Each process received the corrected candidate revision in
`TDNS_Q046_SOURCE_COMMIT`, compiler/target identity, a private output path and
`TDNS_Q046_INCLUDE_ITERATIVE=1`. The executable ran under
`unshare --user --map-root-user --net`, with `ip link set lo up` before exec.
The report records the actual daemon hash. Reusing these equivalent artifacts
avoided another build on the full filesystem; it supplies no new build-profile
or performance qualification.

The reused integration-test executable SHA-256 was
`84d2399c0a43288fa33c3d372af2737c03ed5fdc827a833a111ef0c298c6a22a`.
With sufficient build storage, the standard clean-source reproduction remains
`bash tools/reference/capture_q046_candidate_resource.sh`.

## Verification and limits

`verify_q046_current.py` passes source applicability and reconstructs the
committed comparison. The Q046 Python suite passes all 11 tests. Rust format
checking passes. The full locked workspace build was attempted and failed
while creating `libtdns_resolver-88fda69e65c9bc8f.rlib` with `No space left on
device (os error 28)`. The [later Q046 replay](Q046-WARNING-FREE-REPLAY.md) records the successful
build and Clippy run and the remaining workspace test limitation. No shared build directories were removed.

These corrections strengthen evidence validation.
Hickory/default-pool attribution, iterative timeout parity, condition-level
coverage, independent review and slice acceptance remain separate work.
