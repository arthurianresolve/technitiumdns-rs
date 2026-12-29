# Q040 NSEC3 DS proof-role regression at `a7b412b6`

This focused `S05-VALIDATION-002` replay materializes the parent-side DS
opt-out cases `R8198-NSEC3-OPTOUT/complete-ds-cpe` and
`R8198-NSEC3-OPTOUT/missing-cpe` from the independent RFC 5155 case contract.
It uses the signed synthetic authority in
[`denial_review.rs`](../../../crates/tdns-resolver/tests/denial_review.rs).

The complete case uses a single authenticated NSEC3 record whose owner matches
the closest encloser and whose wraparound interval covers the next-closer name.
The ordinary DS response is accepted as insecure, with AD clear. The paired
negative control supplies an opt-out covering interval without a matching
closest-encloser record; validation rejects it. A single record is allowed to
fill multiple proof roles only when it independently satisfies each role.

The run used Rust 1.99.1, the committed lockfile and candidate
`a7b412b65d8d4f4d19d15de6d3a6584b9c28ccc4`:

```sh
cargo +1.99.1 test --locked -p tdns-resolver --test denial_review
```

All 18 denial-review tests passed; the complete raw test output is retained in
[`test.stdout`](test.stdout). This closes the missing single-record role
regression for ordinary DS validation. Child-apex and mixed parent/child
integration controls, the wider Q040 corpus, independent review and aggressive
proof reuse remain open.
