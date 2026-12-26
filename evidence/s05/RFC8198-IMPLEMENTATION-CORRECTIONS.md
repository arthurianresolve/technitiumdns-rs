# RFC 8198 audit correction record

This record follows the static review in [RFC8198-INDEPENDENT-AUDIT.md](RFC8198-INDEPENDENT-AUDIT.md), which examined candidate `07365661577c5bd84ca4efc12bad8fc5a346aaa8`. The production corrections were committed in `310343c8`; the checks below ran against candidate `c15174e8`, which adds the mixed-zone regression. It does not replace George Dietrichsbruckner's review, a pinned Technitium comparison or S05 acceptance.

| Audit finding | Disposition | Remaining evidence |
| --- | --- | --- |
| F1: selected NSEC3 opt-out dependence was lost before the AD decision. | Ordinary validation now carries the selected next-closer opt-out dependency into the response conclusion. Dependent denial or wildcard-expanded data is marked insecure and AD is cleared; authenticated NSEC3 records and selected signatures remain secure. | Compare complete and incomplete opt-out responses against the pinned original. The 97-case corpus remains unexecuted. |
| F2: a covering opt-out record could bypass the complete parent-side DS proof. | DS NODATA without an exact matching NSEC3 owner now requires a complete closest-encloser and opt-out next-closer proof. The direct covering-record shortcuts were removed. | Pinned-original complete/incomplete DS comparison and integrated signed authority replay. |
| F3: a reused validation result could enlarge newly received DS or signature TTLs. | Corrected and published earlier in `6b4176ec`; the current signed regression checks fresh zero and shorter data/signature TTLs and monotonic proof age. | Pinned-original comparison and independent review remain open. |
| F4: DNAME was treated as a parent-side delegation. | Delegation classification now requires NS without SOA. A separate descendant-denial predicate retains restrictions at DNAME owners and cuts. | Pinned-original exact-owner and descendant comparison. |
| F5: scalar validation results cannot authorize aggressive proof reuse. | No reusable proof token or proof store was added. The internal NSEC3 conclusion only reports ordinary response validation and opt-out dependence. Aggressive synthesis remains disabled. | George's review must approve the proof ownership, identity, lifetime and role model before a checked admission token and synthesis implementation are designed and integrated. |
| F6: NSEC3 endpoint shape and proof context checks were incomplete. | SHA-1 owner and successor digest shapes are checked, combined records must share one zone and parameter set, and the query must be within that zone. | Pinned malformed/mixed-zone comparison, the full reviewed corpus and integrated run. |

The companion [review corpus](RFC8198-REVIEW-CORPUS.json) contains 97 unique standards-derived cases in 16 families, including seven RFC 5155 Appendix B controls. It is an unexecuted specification: candidate output did not determine its expectations, and no family is marked passed. The ordinary regression tests below cover a subset of its concerns and do not qualify aggressive synthesis.

## Candidate checks

On Rust 1.99.1 with candidate `c15174e8`:

- `cargo +1.99.1 test -p tdns-resolver --locked --features fixture-roots --test denial_review`: 11 passed.
- `cargo +1.99.1 test -p tdns-resolver --locked --features fixture-roots --test validation_reuse -- --nocapture`: 8 passed.
- `cargo +1.99.1 test --workspace --locked --jobs 2`: passed, including doc tests. The run used nonincremental, no-debuginfo build settings to fit the VM storage limit.
- `cargo +1.99.1 fmt --all -- --check`: passed.
- `cargo +1.99.1 clippy --workspace --all-targets --locked --jobs 2 -- -D warnings`: passed.

These are functional candidate checks. They do not compare the changed answers or peer work with Technitium, execute all corpus cases, establish MC/DC, or qualify current integrated runtime evidence. The denial regression is in [`denial_review.rs`](../../crates/tdns-resolver/tests/denial_review.rs); positive validation reuse remains covered separately by [`validation_reuse.rs`](../../crates/tdns-resolver/tests/validation_reuse.rs).

## Review status

The ordinary fixes are implemented and pending independent review. The four newly registered compatibility items cite explicit original-evidence gaps and remain pending. The 97-case corpus remains pending independent review and execution. No deviation is approved, no aggressive denial proof is reused, and S05-D remains open.
