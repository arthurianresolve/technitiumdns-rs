# DNSCrypt release decision refresh at `4c12875b`

The [previous decision job](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52451926995/job/162259885203)
rejected the administration input digest after native socket reporting changed
the daemon. It stopped before compilation. The protocol digest was current.

The [hosted capture and independent replay](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52452852584/job/162262930286)
both passed on clean source `4c12875be6395d96cb6b1667c4acf374de4f34d6`.
Each invocation built and ran separate plain and instrumented protocol and
administration tests with locked offline Rust 1.99.1 release builds. The
compiler was `58cf8f9c35b355199727627d07ae34a4e2846d67`, targeting
`x86_64-unknown-linux-gnu`, LLVM 23.1.1. The script and lockfile digests were
`d17c57221f2508b32ddf92728b20eaf4d62bc87a2f1698e62fb4428a91f406b1` and
`779bcb0d1930b4ca1b4b22a321019c7febaada6fb35b3d797e8ec7f47c47d64a`.

The [replacement record](decisions.json) was copied unchanged from artifact
`18115607988`, named
`dnscrypt-decision-capture-4c12875be6395d96cb6b1667c4acf374de4f34d6`.
Its SHA-256 is
`17a87b4c4c3d76445d1b754cae4e8547f031628142e5cbb9903a2252b8455cdf`;
the downloaded artifact archive digest reported by GitHub is
`c98cd96ec0cd14e09f4c32efb85ca2d788989a0af14e06e57bae00a8cdece4f0`.
The earlier record remains in the parent history with digest
`84115c116a7d2e66b85b47f8a774e0647c512d2aecf323f6d04d4541441ca321`.

| Observation | Result |
|---|---|
| Protocol sites | All 57 site maps unchanged; event digest `2ec848f9d2f9a28eb5c1b35850c378814827c0085323b8ef42ee62b8190754f7` unchanged. |
| Administration sites | All 18 site maps unchanged; event digest `1ee303c3196c42fdc885594592f2e8d502ddc247c3dac037c65e44704ba0acb1` unchanged. |
| Administration input digest | Changed from `36ba762cc3441bbbae5b3d44d5061c9ef6fd7490e6db69d4e0aef9f7cc4ab6e0` to `b9a92b9bd15d65e8e283ba8f1de1e574b2b4cd8aa33c192e1a7c4d2af7639d4c`. |
| Protocol input digest | Unchanged: `ded1a0852b4fcefe27fe24ac78e7bf1abe059e757005d7a5cffcbdc33e9cab37`. |
| Wider workspace digest, both sections | `a052403f0d517e7ebb0ced000aad6816239f8e73e65ae204011b84a1b4eb07b1`. |
| Build separation | Plain and instrumented executable digests differ in each section. Both invocations passed their test and observer controls. |
| Independent replay | `python3 -B tools/decision-coverage/dnscrypt.py --release --check` reproduced inputs, rule, sites, events, profile and compiler for both sections. |

The retained capture and replay log digests are respectively
`2ee79b56b63a813d91fbe04686f21cf1b956e02d2e329ec05fb0a29c4a32be74`
and `a71f4e12aa922cd94925af06ece4dfb3bd4c28719dfaa3559f32029346abc3dc`.
Raw runner logs stay in the hosted artifact and local reference directory.

At `fe9cc279`, direct computation of both decision-input digests and the
wider workspace digest matched this capture. Its intervening change only
corrected integration-test report readers; those files are outside this
decision collector's input manifest. The ordinary `--freshness` command and
the source-boundary negative controls passed after installing the record.

This refresh supplies measured source-site observations, not accepted MC/DC
coverage. Compiled-occurrence reconciliation, skipped-input proofs,
independent review and the [open decisions](DECISIONS.md) remain pending.
