# Resolver crate verification at `19082c74`

Candidate revision: `19082c749fa3f5ace580661e4ce8c8fb30ef2008` (`dev`).
Compiler: `rustc 1.99.1 (58cf8f9c3 2026-10-13)`.

The locked resolver crate suite completed with 259 passed, 0 failed, and 1
ignored test. This includes the crate's unit tests and integration test targets.
The ignored test remains excluded from the result.

Additional checks at the same candidate revision passed:

```text
cargo fmt --all -- --check
cargo doc -p tdns-resolver --no-deps
```

The regression suite verifies the current Rust resolver implementation. It does
not compare against the pinned Technitium runtime, qualify the full integrated
daemon, close a compatibility deviation, supply independent review, or accept
S05/S06. The historical JSON reports labelled `8c282fe` remain evidence for
that earlier source revision and are not used to qualify this candidate.
