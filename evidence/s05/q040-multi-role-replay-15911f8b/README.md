# Q040 dual-signer DS-cut regression at `15911f8b`

This replay runs two signed NSEC3 variations at the direct child cut
`c.example. DS`. They are linked to the independent corpus cases
`S05-VALIDATION-002/R8198-DS-CUT/child-apex-no-ds` and
`S05-VALIDATION-002/R8198-DS-CUT/mixed-parent-child`; the generated names and
signer zones are local synthetic fixture parameters for those case contracts.

The fixture gives parent `example.` and child `c.example.` separate Ed25519
keys and trust anchors. The parent-signed exact denial is a positive control.
The child-apex-only proof is rejected for parent-side DS denial. In the mixed
case, the parent NSEC3 record's successor is exactly `H(c.example.)`, so it
cannot cover the next-closer hash. A child-signed opt-out interval does cover
that hash, and explicit ordering assertions confirm the interval. The resolver
rejects combining the parent closest-encloser and child next-closer roles.
Expected outcomes come from the parent-side DS proof requirements in the
corpus, not from Rust output.

Candidate `15911f8b44dd22049fef53adf47f62cb786e0eae` was tested with Rust
1.99.1 and locked dependencies:

```sh
cargo +1.99.1 test --locked -p tdns-resolver --test denial_review
```

All 19 denial-review tests passed; the command output is retained in
[`test.stdout`](test.stdout). These are signed synthetic library regressions.
The [complementary daemon handoff](../denial-handoff/README.md#results-and-limitations)
separately exercises child-apex and mixed parent/child denials with a live local
authority. Matching pinned-original observations for those cases, wider Q040
coverage and independent review remain open. Aggressive synthesis stays
disabled.
