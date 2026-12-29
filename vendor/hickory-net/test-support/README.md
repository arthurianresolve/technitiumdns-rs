# Development-only Hickory test support

`src/lib.rs` starts with the network/metrics test helper from Hickory DNS commit
`12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa`, upstream path
`tests/test-support/src/lib.rs`, blob `e7b24e50ee789dc2b28d58c6b451ad35886712f6`.
It restores the mock provider used by the vendored resolver's unit tests.
The upstream MIT/Apache-2.0 notices are retained in the parent directory.
The local `MockRecord::aaaa` builder supplies typed IPv6 answers so the TCP
reuse regression can exercise both A and AAAA without a public resolver.

The local manifest makes upstream workspace dependencies explicit, binds
`hickory-net` and `hickory-proto` to the adjacent project forks, and retains the
existing `critical-section/std` test link support. The unused upstream resolver
dependency is omitted. This helper is a dev dependency of the vendored packages,
not a daemon dependency or required external service.

Keep its mocks aligned with the pinned supplier API when updating the forks.
Review local changes and the known-defect ledger at that update; an upstream
pin alone gives no acceptance or defect-free claim. When an upstream release
supplies the required fixes, requalify the tests and retire the local fork and
helper through the normal dependency review.
