# Current egress deadline and TLS policy harness

This is the historical `e2918637` capture. Its two reports remain source-bound
to that runtime and are verified in archive mode. The current-source repeat is
in [release-harness-accf4b56](../release-harness-accf4b56/README.md); the
historical records and pair identities remain unchanged.

At producer `e2918637`, two separate optimized nightly harness builds repeat
the four frozen egress-deadline and TLS-policy cases. Both runs yield the four
candidate condition pairs and reject all seven negative controls. The raw
audit reconstructs all eight profiles from their measured binaries, build
records, certificates, application output and LLVM exports. The binaries,
certificates and eight raw-profile hashes are distinct across the runs.

The [first](a.json) and [second](b.json) reports bind the full runtime snapshot,
collector, harness, peer and workspace lockfile. Their measured runtime inputs
equal `f698fba4`, including published dev through `6ab07300`. The current
`egress.rs` SHA-256 is
`07136d5da2c5b01ca358ef3b70a6a1d80313bbf20eabf63f011bfb65996f313e`.
The deadline condition is at 389:8 and the TLS-version condition at 84:29;
the collector resolves each source location in its named function before
matching the actual compiled occurrence.

Run `python3 -B tools/reference/verify_s03_release_harness.py`. The follow-up
verifier requires this current qualification before checking the earlier
release-profile report against its original publication commit `c7f44e45`.
The historical `egress.rs` hash
`e5103d719f487f9b9ade581be43566caad914140c7c382936636444d78961639`
and the original report remain unchanged. Other historical transport scopes
retain their own guards and review obligations.

Nineteen focused harness/freshness tests and thirty historical S03
follow-up/checker tests pass. The full verifier now passes this release-harness
check and stops at the separate stale UDP receive-harness identity. The full
evidence gate remains open.

An initial collector attempt failed before compilation because its locator
name was shadowed by a local observation variable. That failed attempt is
retained outside Git and excluded from these results. The corrected collector
produced both reports above.

These are harness candidates awaiting independent review. There is no daemon
release pair credit, accepted MC/DC pair, complete denominator, coverage
percentage or S03 acceptance. The newer canonical-peer change on dev is
outside this measured runtime and still requires reconciliation.
