# Concurrent Q046 pair at `988875aa`

These three normalized reports are byte-for-byte copies of the independent
pair published in `1a0f6f89`, with actual producer
`988875aa37becc306dec7901a4b392d741da0dcf`. [archive.json](archive.json) preserves
their digests. Replaying them against the unchanged original observations
matches all 13 original fields, checks 25 candidate-only fields and rejects
63 candidate controls, retaining the original's 14 controls.

The compiled Rust inputs match the runtime used by the
[current pair at d032896c](../q046-configured-d032896c/README.md). However,
this producer's older capture recipe differs from the current offline recipe.
The strict source guard rejects that input difference; no recipe exception is
applied to claim current qualification for this archive. The current registration
uses the new offline recipe and the additional persistence-module source input.

The incoming threshold fingerprint refresh is not adopted as a new source
exception. Historical equivalence tests retain their reviewed source and
fingerprint; current implementations qualify through fresh exact inputs.
Independent review, unmeasured ownership scopes and S01 acceptance remain open.
