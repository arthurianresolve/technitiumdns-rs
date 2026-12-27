# RFC 8198 audit correction record

This record follows the static review in [RFC8198-INDEPENDENT-AUDIT.md](RFC8198-INDEPENDENT-AUDIT.md), which examined candidate `07365661577c5bd84ca4efc12bad8fc5a346aaa8`. The original corrections were committed in `310343c8`; current denial tests materialize cases in NSEC-EXACT, NSEC3-ROLES, NSEC-NAME, ENT, CANONICAL, DNAME, DS-CUT, NSEC3-OPTOUT and NSEC3-SHAPE. This record does not replace George Dietrichsbruckner's review, pinned-Technitium comparison or S05 acceptance.

| Finding | Disposition | Remaining evidence |
| --- | --- | --- |
| F1: selected NSEC3 opt-out dependence was lost before the AD decision. | Ordinary validation carries selected next-closer opt-out dependence into the response conclusion. Dependent denial and wildcard-expanded data are insecure and AD is clear; authenticated NSEC3 RRsets and selected signatures remain secure. | Compare complete and incomplete opt-out responses with the pinned original. |
| F2: a covering opt-out record could bypass the complete parent-side DS proof. | DS NODATA without an exact matching NSEC3 owner requires a complete closest-encloser and opt-out next-closer proof. | Pinned-original complete/incomplete DS comparison and integrated signed-authority replay. |
| F3: a reused validation result could enlarge newly received DS or signature TTLs. | Corrected and published earlier in `6b4176ec`; signed regressions check fresh zero and shorter data/signature TTLs and monotonic proof age. | Pinned-original comparison and independent review. |
| F4: DNAME was treated as a parent-side delegation. | Delegation classification requires NS without SOA. A separate descendant-denial predicate retains restrictions at DNAME owners and cuts. | Pinned-original exact-owner and descendant comparison. |
| F5: scalar validation results cannot authorize aggressive proof reuse. | No reusable proof token or proof store was added. Aggressive synthesis remains disabled. | George's review must approve proof ownership, identity, lifetime and role model before checked admission and synthesis are designed or integrated. |
| F6: NSEC3 endpoint shape and proof context checks were incomplete. | SHA-1 owner and successor digest shapes are checked. Combined proof records must share one zone and parameter set, and the query must be within that zone. | Pinned malformed/mixed-zone comparison and integrated replay. |
| F7: exact-owner NSEC proof could authenticate NODATA for NSEC or RRSIG when bitmap bits were clear. | Exact-owner validation rejects NSEC and RRSIG NODATA regardless of bitmap bits. Fifteen signed synthetic variants across all six NSEC-EXACT cases pass. The pre-fix regression authenticated the empty-bitmap NSEC case. | Pinned-original comparison and independent review. |
| F8: an authenticated NSEC from a parent or sibling zone could satisfy a child-zone denial using the child's SOA. | NSEC candidates are limited to the response SOA zone, including both owner and next-domain names. The parent-zone interval regression failed before the correction and passes after it. | Pinned-original comparison and independent review. |

The [97-case corpus](RFC8198-REVIEW-CORPUS.json) spans 16 families, including seven RFC 5155 Appendix B controls. The initial library mapping covered 40 IDs across nine families in 53 signed configurations. The [subsequent daemon replay](denial-corpus-608c18b5/README.md) exercised all 40 specified questions and 19 additional IDs. It records the differences between direct dispatch, timeout and ordinary validation. Expected semantic verdicts come from the corpus. No result qualifies aggressive synthesis.

## Candidate checks

On Rust 1.99.1, candidate source commit `bb03ab7b1bf3f94e780b5a3857d0a32a5565df0a`:

- `CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_TEST_INCREMENTAL=false cargo test -p tdns-resolver --test denial_review --locked --jobs 1`: 17 passed, covering 53 unique signed fixture configurations across 40 materialized corpus cases.
- The pre-fix `s05_validation_002_exact_nsec_cannot_prove_nsec_or_rrsig_absence` run failed on the empty-bitmap NSEC query, as expected.
- `cargo test -p tdns-resolver --locked --jobs 1`: the full resolver package suite passed after F8, including 17 denial-review tests.
- `cargo fmt --all -- --check` and corpus JSON parsing passed. The final resolver all-target Clippy retry did not complete: rebuilding `aws-lc-sys` ran out of space on the shared filesystem.
- A one-job locked workspace test retry did not complete: linking the `hickory-proto` lib test exhausted the shared filesystem (47 MB remained) and `rust-lld` exited with a bus error. The full `tdns-resolver` package test suite passed separately.

Earlier workspace and all-target Clippy runs at candidate `c15174e8` are historical evidence and do not cover F7 or F8. Candidate tests are functional evidence only. Pinned-original response and peer-work comparisons, the remaining corpus cases, MC/DC and current integrated runtime evidence remain open. The ordinary denial tests are in [`denial_review.rs`](../../crates/tdns-resolver/tests/denial_review.rs); positive validation reuse is covered separately in [`validation_reuse.rs`](../../crates/tdns-resolver/tests/validation_reuse.rs).

## Review status

Ordinary fixes are implemented and pending independent review. Six compatibility items cite explicit original-evidence gaps and remain pending. The [paired lifetime replay](denial-corpus-647fc959/README.md) added six DS cases. It exposed a separate F3 storage error at `45e0ce2d`. The correction at `647fc959` limits the stored verdict by the first selected signature and checks wall time again on reuse.

The [boundary replay](denial-corpus-8564f04e/README.md) reproduced a second error. At exact signature expiration the resolver cached SERVFAIL for a fresh denial. At `3d2df51c` fresh validation includes that second and returns TTL zero. Reuse still requires positive remaining time. Five lifetime cases and one mixed NSEC3 case bring coverage to 71 of 97 IDs. The remaining 26 IDs, additional variations, independent corpus review and the S05-D decision remain open. Aggressive synthesis stays disabled.
