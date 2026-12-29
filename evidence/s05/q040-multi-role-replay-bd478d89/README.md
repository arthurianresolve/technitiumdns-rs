# Q040 NSEC3 DS proof-role replay on merged `dev` at `bd478d89`

This rerun checks the ordinary parent-side DS opt-out role regression after
reconciling the branch with the current `origin/dev` tip `0e815b1a`. It uses
the independently specified cases
`R8198-NSEC3-OPTOUT/complete-ds-cpe` and
`R8198-NSEC3-OPTOUT/missing-cpe` in the signed synthetic authority from
[`denial_review.rs`](../../../crates/tdns-resolver/tests/denial_review.rs).

One authenticated NSEC3 owner matches the closest encloser, and its
wraparound interval covers the next-closer name. The DS response is accepted
as insecure with AD clear. A paired opt-out interval demonstrably covers the
next closer but has no closest-encloser owner match; validation rejects it.
The role can be shared by one record only when both predicates hold.

The candidate was `bd478d894da754f9eb6e2c8649a374f738a1f67d`, built and tested
with Rust 1.99.1 and the locked workspace dependencies:

```sh
cargo +1.99.1 test --locked -p tdns-resolver --test denial_review
```

All 18 denial-review tests passed. The full command output is retained in
[`test.stdout`](test.stdout). The run preserves the child-apex and mixed
parent/child proof cases, wider Q040 corpus, independent review and aggressive
proof reuse as open work.
