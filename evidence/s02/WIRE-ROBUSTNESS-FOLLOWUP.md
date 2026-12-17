# S02 wire robustness follow-up

17 December 2026. A supplied server comparison recommended a new parser fuzz
target and several architectural changes. It did not inspect the public
`technitiumdns-rs` repository, and its product rankings and performance
numbers are not evidence for this implementation.

The [S02 acceptance](ACCEPTANCE.md) already records malformed compression and
EDNS mutation checks. The existing
[`S02-WIRE-MALFORMED-001` regression](../../crates/tdns-wire/tests/datagram.rs)
flipped every byte in three reviewed synthetic DNS packets. This follow-up
adds one-byte deletion and insertion of `0x00`, `0xc0` and `0xff` at every
position of the same packets, with a successful decode of each unmodified
seed as the positive control. A separate existing test already covers every
truncation prefix, a trailing octet and the 65,536-byte rejection; that work
was not duplicated. The property is that malformed bytes never panic the
decoder. Acceptance of a particular mutated packet is not inferred from a
Rust-produced expected answer. This deterministic regression is **not** a
coverage-guided fuzz campaign or a conformance claim.

A later follow-up added the [isolated datagram fuzz target](../../fuzz/README.md)
with a separate lockfile and four synthetic seeds. On Rust 1.99.1 with
`cargo-fuzz` 0.13.2 and sanitizer disabled, a bounded 10,000-input run completed
without a crash. This is a new candidate-only check, not a retroactive claim
about S02 acceptance or exhaustive coverage. The default AddressSanitizer run
failed before compilation because the stable compiler rejects its nightly
`-Zsanitizer` flag; that environment limitation is distinct from a parser
finding. S15 still needs a sustained fuzz campaign and broader conformance.
The final fixed-seed run loaded four synthetic packets and completed all
10,000 requested executions. The separate fuzz lockfile scanned clean against
1,659 RustSec advisories with `cargo audit --file fuzz/Cargo.lock --deny warnings`.
The advisory workflow now audits both lockfiles on a fuzz-lockfile change and
on its weekly schedule.
Root metadata still lists 12 workspace packages and excludes the fuzz package;
the production `Cargo.lock` did not change. The 19 datagram tests, workspace
build, fuzz-target Clippy and formatting, 206 evidence-checker tests, and
287-pair API plan check passed on the same candidate tree.

| Proposed architectural change | Current disposition |
| --- | --- |
| Lock-free zone snapshots and a split control plane | `tdns-authority::Store` already publishes immutable `Arc<Snapshot>` generations through a short `RwLock` read, with serialized writes. The daemon keeps management separate from DNS dispatch. Replacing the lock needs a measured Q042 workload and publication/cancellation replay. |
| Per-core listeners and `SO_REUSEPORT` | The current bounded dispatcher has tested admission and recovery. Q042/S15 requires loss, tail-latency, CPU and memory measurements on the target host before changing socket topology. |
| A second packet cache | The existing caches partition views, ECS scope, checking mode, validation and stale state. A finished-wire cache would need an independently verified key and invalidation model; it cannot safely be inserted solely for presumed speed. |
| Middleware, Wasm/Lua hooks or a `ZoneBackend` family | These extend the modular-monolith dependency and security boundary without an S05/S06 acceptance need. Keep the approved route, policy and generation interfaces until a behavior or deployment requirement demands another backend. |
| Aggressive NSEC synthesis | The native resolver now preserves exact-query validated negative proofs, but [Q040](../../technitiumdns-rs/Technitium-Rust-Behaviour-Questions.tsv) and the [negative-proof review](../s05/NEGATIVE-PROOF-REVIEW.md) remain open. [RFC 8198](https://www.rfc-editor.org/rfc/rfc8198.html) cross-name synthesis needs its own denial-proof and lifetime evidence. |

`Cargo.toml` already forbids project-owned unsafe code. The architecture
already assigns bounded fuzzing and independent conformance to S15. This
follow-up changes only a test; it does not reopen the historical S02
acceptance or start S07.

Rust 1.99.1 commands on the test-only tree:

```sh
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 test -p tdns-wire --test datagram --locked
cargo +1.99.1 clippy -p tdns-wire --all-targets --locked -- -D warnings
python3 -B tools/reference/verify_evidence.py
python3 -B tools/check_api_plan.py
```

The datagram suite passed 19 tests, Clippy and formatting passed, the evidence
checker passed 204 tests, and the API checker found 287 consistent plan pairs.
