# Denial and lifetime refresh

Cases: ordinary S05 denial validation, denial work bounds and paired validation
lifetimes. These captures bind the full Rust tree `0f2b237894587bec784e9281f190fa7c0cff0fc9`
and the ordinary daemon recorded in [build.json](build.json), built at
`c6e0574f2beb7b3585e6dac37178bf4deaeeb381`. They precede the Q046 ownership
tests at `c9143453`; they do not qualify that later full crate tree.

| Report | Processes | Client replies | Peer queries | Anchors |
| --- | ---: | ---: | ---: | ---: |
| [Ordinary denials](report.json.gz) | 154 | 322 | 878 | 152 |
| [Current bounds](bounds.json.gz) | 72 | 192 | 584 | 66 |
| [Historical before bounds](bounds-before.json.gz) | 72 | 192 | 576 | 66 |
| [Paired lifetimes](lifetimes.json.gz) | 104 | 392 | 446 before / 448 after | 52 |

The ordinary denial producer is `830ca55d`; bounds and lifetime captures use
`aaa6cdc3`. Verifiers own these producer pins and preserve the earlier archives.
Report metadata cannot select an arbitrary producer or baseline.

The original before-fix executable from `608c18b5` was unavailable in the
retained locations searched. Its original build metadata remains in
`../denial-corpus-608c18b5/build.json`. The fresh paired lifetime capture instead
uses the separately recorded [independent rebuild](before-build.json) of that
exact source. Compiler, Cargo, lockfile, features and profile match the original;
the recorded job count and incremental settings differ. The image is not
claimed to be bit-identical. Both failing and corrected behavior reproduced.

Resource sampling waits for installed SIGUSR1 and SIGTERM handlers rather than
assuming listener output proves readiness. It parses the baseline's schema 3
and candidate's schema 4 separately and rejects missing, duplicate, unavailable
or negative samples. It preserves all eight measured cache/reuse fields.

Verification on the pre-Q046-ownership tree:

```sh
python3 -B tools/reference/verify_denial_corpus.py
python3 -B tools/reference/verify_validation_lifetimes.py
python3 -B tools/reference/verify_denial_bounds.py
```

The five focused Python suites passed 26 tests in the reviewed dnspython 2.9.2 /
cryptography 51.0.1 environment. Raw observations, excluded attempts, rebuilt
source and images remain local under `.reference/current-*`; only synthetic
projections and build records are committed. These results grant no independent
review, deviation approval, accepted MC/DC pair or slice acceptance.
