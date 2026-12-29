# Q040 NSEC3 DS proof-role replay at `1d34400b`

This current-candidate replay exercises the independently specified
`R8198-NSEC3-OPTOUT/complete-ds-cpe` and
`R8198-NSEC3-OPTOUT/missing-cpe` cases through the signed synthetic authority
in [`denial_review.rs`](../../../crates/tdns-resolver/tests/denial_review.rs).
The fixture now uses the direct child cut `c.example. DS`: one authenticated
NSEC3 owner matches `H(example.)`, and the same record's interval covers
`H(c.example.)`.

The paired negative control's owner does not match the closest encloser, while
its asserted interval ordering proves that it covers `H(c.example.)`. The
candidate accepts the complete proof as insecure and rejects the incomplete
proof. These checks cover one record filling both roles without allowing an
opt-out covering record to replace the closest-encloser requirement.

Candidate `1d34400b824eb1d49a8b3aafa1c55411286bf7bf` was tested with Rust
1.99.1 and locked dependencies:

```sh
cargo +1.99.1 test --locked -p tdns-resolver --test denial_review
```

All 18 denial-review tests passed; the command output is retained in
[`test.stdout`](test.stdout). Child-apex and mixed parent/child proof
integration, wider Q040 scope, independent review and aggressive proof reuse
remain open.
