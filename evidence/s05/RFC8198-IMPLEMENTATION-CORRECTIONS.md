# RFC 8198 audit correction record

This record follows the static review in [RFC8198-INDEPENDENT-AUDIT.md](RFC8198-INDEPENDENT-AUDIT.md), which examined candidate `07365661577c5bd84ca4efc12bad8fc5a346aaa8`. The original corrections were committed in `310343c8`; current denial tests materialize cases in NSEC-EXACT, NSEC3-ROLES, NSEC-NAME, ENT, CANONICAL, DNAME, DS-CUT, NSEC3-OPTOUT and NSEC3-SHAPE. This record does not replace George Dietrichsbruckner's review, pinned-Technitium comparison or S05 acceptance.

| Finding | Disposition | Remaining evidence |
| --- | --- | --- |
| F1: selected NSEC3 opt-out dependence was lost before the AD decision. | Ordinary validation carries selected next-closer opt-out dependence into the response conclusion. Dependent denial and wildcard-expanded data are insecure and AD is clear; authenticated NSEC3 RRsets and selected signatures remain secure. | Check the unsigned referral and review opt-out handling. |
| F2: a covering opt-out record could bypass the complete parent-side DS proof. | DS NODATA without an exact matching NSEC3 owner requires a complete closest-encloser and opt-out next-closer proof. The direct-child-cut replay at [`1d34400b`](q040-multi-role-replay-1d34400b/README.md) checks complete and missing-closest-encloser cases, including one record satisfying both roles. The dual-signer library replay at [`15911f8b`](q040-multi-role-replay-15911f8b/README.md) adds signed NSEC3 variations for the stable `R8198-DS-CUT/child-apex-no-ds` and `R8198-DS-CUT/mixed-parent-child` cases; the child opt-out interval covers the next-closer hash but cannot combine with the parent closest-encloser record. The current-source two-order [daemon handoff](denial-handoff/a270ccb1-report.json.gz) exercises both signed cases and pairs each resolver reply with a live local-authority control. The [pinned-original comparison](denial-handoff/DS-CUT-ORIGINAL-COMPARISON.md) records matching SERVFAIL/AD state and EDE 9 vs EDE 6 and cold-work differences. | Candidate-source freshness and the paired case comparison are complete. Obtain independent review of the EDE and peer-work disposition, complete remaining Q040 observations and obtain slice acceptance. |
| F3: a reused validation result could enlarge newly received DS or signature TTLs. | Corrected and published earlier in `6b4176ec`; signed regressions check fresh zero and shorter data/signature TTLs and monotonic proof age. | Independent review and structural coverage. |
| F4: DNAME was treated as a parent-side delegation. | Delegation classification requires NS without SOA. A separate descendant-denial predicate retains restrictions at DNAME owners and cuts. | Check actual descendant redirection and denial at a CNAME target. |
| F5: scalar validation results cannot authorize aggressive proof reuse. | No reusable proof token or proof store was added. Aggressive synthesis remains disabled. | George's review must approve proof ownership, identity, lifetime and role model before checked admission and synthesis are designed or integrated. |
| F6: NSEC3 endpoint shape and proof context checks were incomplete. | SHA-1 owner and successor digest shapes are checked. Combined proof records must share one zone and parameter set, and the query must be within that zone. | Trace the two timeout profiles and integrate the malformed cases. |
| F7: exact-owner NSEC proof could authenticate NODATA for NSEC or RRSIG when bitmap bits were clear. | Exact-owner validation rejects NSEC and RRSIG NODATA regardless of bitmap bits. Fifteen signed synthetic variants across all six NSEC-EXACT cases pass. The pre-fix regression authenticated the empty-bitmap NSEC case. | Review the validator results separately from direct RRSIG refusal. |
| F8: an authenticated NSEC from a parent or sibling zone could satisfy a child-zone denial using the child's SOA. | NSEC candidates are limited to the response SOA zone, including both owner and next-domain names. The parent-zone interval regression failed before the correction and passes after it. | Check nested signers with both endpoints inside the child and obtain independent review. |

The [97-case corpus](RFC8198-REVIEW-CORPUS.json) spans 16 families, including seven RFC 5155 Appendix B controls. The initial library mapping covered 40 IDs across nine families in 53 signed configurations. The [subsequent daemon replay](denial-corpus-608c18b5/README.md) exercised all 40 specified questions and 19 additional IDs. It records the differences between direct dispatch, timeout and ordinary validation. Expected semantic verdicts come from the corpus. No result qualifies aggressive synthesis.

## Candidate checks

On Rust 1.99.1, candidate source commit `bb03ab7b1bf3f94e780b5a3857d0a32a5565df0a`:

- `CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_TEST_INCREMENTAL=false cargo test -p tdns-resolver --test denial_review --locked --jobs 1`: 17 passed, covering 53 unique signed fixture configurations across 40 materialized corpus cases.
- The pre-fix `s05_validation_002_exact_nsec_cannot_prove_nsec_or_rrsig_absence` run failed on the empty-bitmap NSEC query, as expected.
- `cargo test -p tdns-resolver --locked --jobs 1`: the full resolver package suite passed after F8, including 17 denial-review tests.
- `cargo fmt --all -- --check` and corpus JSON parsing passed. The final resolver all-target Clippy retry did not complete: rebuilding `aws-lc-sys` ran out of space on the shared filesystem.
- A one-job locked workspace test retry did not complete: linking the `hickory-proto` lib test exhausted the shared filesystem (47 MB remained) and `rust-lld` exited with a bus error. The full `tdns-resolver` package test suite passed separately.

At candidate `a7b412b65d8d4f4d19d15de6d3a6584b9c28ccc4`, the expanded
`cargo +1.99.1 test --locked -p tdns-resolver --test denial_review` run passed
all 18 tests. The added `R8198-NSEC3-OPTOUT` regression confirms an
authenticated single NSEC3 can satisfy both closest-encloser and next-closer
roles when its interval permits, while the paired missing-closest-encloser
case is rejected. This does not close the child-apex or mixed parent/child
integration cases.

After reconciling with `origin/dev` at `0e815b1a`, the same locked test command
passed all 18 tests on candidate `bd478d894da754f9eb6e2c8649a374f738a1f67d`.
The follow-up at `1d34400b824eb1d49a8b3aafa1c55411286bf7bf` reran all 18 tests
after anchoring the complete and incomplete cases at the direct child cut
`c.example. DS`. Both interval-order assertions pass; the negative control
covers the next-closer hash but has no closest-encloser match. At candidate
`15911f8b44dd22049fef53adf47f62cb786e0eae`, the locked denial-review suite
passed 19 tests. Its dual-signer `c.example. DS` controls map to the stable
`R8198-DS-CUT/child-apex-no-ds` and `R8198-DS-CUT/mixed-parent-child` cases.
They reject a child-apex proof and a mixed parent/child proof set whose
child-signed opt-out interval would otherwise supply the parent's missing
next-closer role. These are signed synthetic library regressions and complement the daemon
local-authority cases in the [denial handoff](denial-handoff/README.md#results-and-limitations).
Pinned-original comparison for these cases, wider Q040 scope, independent
review and aggressive synthesis remain open.

Earlier workspace and all-target Clippy runs at candidate `c15174e8` are historical evidence and do not cover F7 or F8. Candidate tests are functional evidence only. The [subsequent workspace and integration results](COMPATIBILITY-ADJUDICATION.md#ordinary-dnssec-denial-validation) cover the retries and remaining limits. The ordinary denial tests are in [`denial_review.rs`](../../crates/tdns-resolver/tests/denial_review.rs); positive validation reuse is covered separately in [`validation_reuse.rs`](../../crates/tdns-resolver/tests/validation_reuse.rs).

## Review status

Ordinary fixes are implemented and pending independent review. The [pinned comparison](signed-original-90402015/README.md) supplies original observations for F1–F4 and F6–F8. In particular, both daemons refused direct RRSIG requests without contacting the peer. The five NSEC queries reached validation and differed on every cold response. The [integrated lifetime replay](signed-original-90402015/README.md#ttl-and-signature-boundaries) also checked 192 local authority replies with reporting off. The [paired lifetime replay](denial-corpus-647fc959/README.md) added six DS cases. It exposed a separate F3 storage error at `45e0ce2d`. The correction at `647fc959` limits the stored verdict by the first selected signature and checks wall time again on reuse.

The [boundary replay](denial-corpus-8564f04e/README.md) reproduced a second error. At exact signature expiration the resolver cached SERVFAIL for a fresh denial. At `3d2df51c` fresh validation includes that second and returns TTL zero. Reuse still requires positive remaining time. Five lifetime cases and one mixed NSEC3 case bring coverage to 71 of 97 IDs. The remaining 26 IDs, additional variations, independent corpus review and the S05-D decision remain open. Aggressive synthesis stays disabled.
