# DNSCrypt decision source refresh at `f13be0b`

This capture uses committed source
`f13be0b57cdaaf8c8fe8caa931f49664e5f746d9`, including the runtime changes
through `35982ed`. The prior [vendored-runtime refresh](SOURCE-REFRESH-FC8A9AC.md)
remains historical. New vendored Hickory sources and manifests made both
recorded decision-input hashes stale. The collector and its input boundary
were unchanged; digest replacement alone was not used as verification.

## Observations

On Linux x86_64 with Rust 1.99.1, the full locked, offline release capture
compiled and executed uninstrumented and instrumented protocol and
administration test binaries. The [updated report](decisions.json) retains
all 57 protocol and 18 administration site maps, event digests, compiler,
profile and DC-TRACE-2 rule from the preceding record. Protocol source-input
and workspace digests changed. Administration source-input, workspace and
both executable digests changed. The protocol executable hashes were unchanged.

The full workspace digest remains attributed to the captured `f13be0b`
source. The separate `inputs` gate checks the decision-relevant source and
harness files, including both vendored Hickory packages. A later unrelated
integration-test change does not turn this into a new workspace capture.

A separate disposable `--release --check` capture reproduced both reports.
The source-freshness preflight and all seven input-boundary controls pass.
This repeated execution is not independent engineering approval.

No new condition independence, skipped-input proof, release denominator,
MC/DC percentage, compatibility approval or integrated slice acceptance is
claimed. The [project-owned vendored obligations](../../technitiumdns-rs/Technitium-Rust-Decision-Coverage.md#project-owned-vendored-changes)
and broader resolver integration remain separate.

## Reproduction

Run in a disposable checkout of this revision with locked dependencies available:

```sh
mkdir -p .reference/reconcile/tmp
TMPDIR="$PWD/.reference/reconcile/tmp" RUSTUP_TOOLCHAIN=1.99.1 \
  python3 -B tools/decision-coverage/dnscrypt.py --release \
  > .reference/reconcile/decisions-capture.json
# Review the capture, then replace evidence/dnscrypt/decisions.json with it.
TMPDIR="$PWD/.reference/reconcile/tmp" RUSTUP_TOOLCHAIN=1.99.1 \
  python3 -B tools/decision-coverage/dnscrypt.py --release --check
python3 -B tools/decision-coverage/dnscrypt.py --freshness
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
```

The host default toolchain is unchanged. Raw build logs remain ignored in the
verification worktree under `.reference/reconcile-f13/`. Only the reviewed
synthetic report is committed. Retained capture records:

| Record | SHA-256 |
|---|---|
| `decisions-before.json` | `b03ab5ca357dca86d0fc3afe510268e75f8c65c79b1d18ff784ae74cc8a3330a` |
| `decisions-capture.json` | `b5a4ac7acd3cb518feaa2690e1bf742b6eb1e6b619d38dd2ea88ee04a62c297e` |
| `decisions-capture.log` | `72760d44a0d94cdaf2c5ffeb09a4a905cb912a8dac28f10a557c6c822cd1c160` |
| `decisions-check.log` | `523d137793aa906a4d532a34171e746eb6aa31216eed4bb10903806beecd4291` |
