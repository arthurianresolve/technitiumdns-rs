# S02 early zone import fuzz follow-up

On 22 December 2026, the isolated `legacy_zone` target exercised the actual
`tdns-legacy` envelope and early zone readers with a 32-record limit. Its four
starting inputs came from the two reviewed synthetic DZ fixtures and explicit
unsupported DZ4 and over-budget controls. The locked fuzz workspace is separate
from the production Cargo workspace.

| Check | Observed result |
| --- | --- |
| Rust 1.99.1 without sanitizer | 100,000 inputs completed without a crash |
| `nightly-2026-11-09` with AddressSanitizer | 1,000,000 inputs completed in 21 seconds without a crash or sanitizer report from a fresh four-seed corpus |
| Input limit and fuzzer seed | 4,096 bytes and `20261222` |
| Locked dependency audit | 91 fuzz workspace packages scanned with no reported advisory |
| Existing `tdns-legacy` fixture tests | Two tests passed against the pinned DZ2 and DZ3 record values and malformed controls |

The fuzz target reads versioned envelopes, attempts the supported import and
inspects the successful result. A panic or sanitizer report is a failure.
The test does not infer a reference result from Rust output. The original
case expectations remain in [the S02 acceptance](ACCEPTANCE.md) and its fixture
manifests. Raw fuzzer logs and the evolving corpus remain under ignored
`.reference/` and `fuzz/corpus/` paths.
The sanitizer campaign used a newly generated corpus under
`.reference/s02-fuzz-clean`, separate from the earlier unsanitized corpus.

DZ4 body import, later record metadata, conformance against additional
independent implementations and a complete critical decision denominator
remain open. This campaign adds crash evidence to the historical S02 scope.
