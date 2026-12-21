# DNSCrypt decision evidence at `999407e`

The [request-local DS signal reuse change](../s05/PQ-DNSSEC-DS-SIGNAL-999407E.md)
changed the vendored Hickory network inputs bound by both DNSCrypt decision
sections. The [replacement report](decisions.json) was captured at
`999407e1ccd61a5346e0901beb919e829570564e` with Rust 1.99.1 on Linux x86_64.
Disposable locked offline release-profile builds ran the uninstrumented and
instrumented protocol and administration cases. All 57 protocol and 18
administration sites and both event digests match the
[previous capture](SOURCE-REFRESH-37AE958.md). The input and workspace digests
and the administration executables changed. Independent decision review
and the release MC/DC inventory remain open.

A separate disposable release-profile replay reproduced both sections.
Freshness, the input-boundary controls and the paired-sample integrity
check also passed.

```sh
RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --release
RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --release --check
python3 -B tools/decision-coverage/dnscrypt.py --freshness
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
```
