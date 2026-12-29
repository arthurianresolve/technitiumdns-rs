# Q040 NSEC3 delegation proof scope replay at `a5541ec1`

This replay extends the [direct-cut role controls](../q040-multi-role-replay-1d34400b/README.md)
with separate parent and child signers. The signed synthetic authority gives
`example.` and `c.example.` independent Ed25519 keys and trust anchors. It
exercises the ordinary resolver validator; it does not enable RFC 8198 proof
reuse.

These are signed NSEC3 variations of the stable
`S05-VALIDATION-002/R8198-DS-CUT/child-apex-no-ds` and
`S05-VALIDATION-002/R8198-DS-CUT/mixed-parent-child` cases in the
[independent corpus](../RFC8198-REVIEW-CORPUS.json). Their expected results
follow the parent-side DS proof rule: a child-signed apex denial cannot
establish parent-side DS absence, and proof roles must not combine across
signer zones.

For `c.example. DS`, a parent-signed exact NSEC3 proof is the positive control
and authenticates the parent-side DS denial. A child-apex NSEC3 signed by the
child key is rejected as a DS denial. The mixed-zone control signs the
closest-encloser record with the parent key and makes its successor hash exactly
`H(c.example.)`, so it cannot cover the next-closer hash. A child-signed opt-out
interval does cover `H(c.example.)`; the regression asserts the hash ordering
and rejects combining those roles across zone signers.

Candidate `a5541ec1cb04f52018a83beeded2239a5b252940` was tested with Rust
1.99.1 and locked dependencies:

```sh
cargo +1.99.1 test --locked -p tdns-resolver --test denial_review
```

All 19 denial-review tests passed; the captured command output is retained in
[`test.stdout`](test.stdout). This closes the library-level child-apex and
mixed parent/child proof regression gap. The [complementary daemon handoff](../denial-handoff/README.md#results-and-limitations)
separately covers these cases against a live local authority. Pinned-original
observations for them, remaining Q040 work and independent review remain open.
Aggressive synthesis remains disabled.
