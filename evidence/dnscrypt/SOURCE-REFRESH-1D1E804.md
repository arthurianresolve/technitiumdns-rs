# DNSCrypt decision source refresh after the PQ policy

The [decision report](decisions.json) was refreshed for the policy runtime
introduced at `1d1e804fe31c28fa40d8848b755b4c7bd54752dc`. The peer-only change
at `497990e` does not change its decision inputs or workspace digest. The
[previous source refresh](SOURCE-REFRESH-63C8E81.md) remains historical.

The primary capture used Rust 1.99.1, locked offline dependencies and the
release profile. Disposable protocol and administration builds executed both
uninstrumented and instrumented cases. The new same-version Hickory resolver
vendor is included in source inputs and disposable builds, alongside the
protocol and network vendors.

Review against the preceding report found identical **57 protocol and 18
administration sites**, event digests, compiler, profile and DC-TRACE-2 rule.
Source-input and workspace digests changed. Administration executable digests
changed; protocol executable digests did not. A separate disposable
`--release --check` build reproduced both reports. Freshness and all seven
input-boundary controls pass. This adds no MC/DC credit, independent policy
approval or integrated acceptance.

```sh
mkdir -p .reference/pq-policy-dnscrypt-runs
TMPDIR="$PWD/.reference/pq-policy-dnscrypt-runs" RUSTUP_TOOLCHAIN=1.99.1 \
  python3 -B tools/decision-coverage/dnscrypt.py --release
TMPDIR="$PWD/.reference/pq-policy-dnscrypt-runs" RUSTUP_TOOLCHAIN=1.99.1 \
  python3 -B tools/decision-coverage/dnscrypt.py --release --check
python3 -B tools/decision-coverage/dnscrypt.py --freshness
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
```

Only the reviewed synthetic report is committed. Raw files remain under
`.reference/`; the primary capture and repeat verification are separate:

| Record | SHA-256 |
| --- | --- |
| `q044-pq-policy-dnscrypt-before.json` | `6893ea6a17462068b495395760112ff9330b97475212f83bdf612b033b1621ae` |
| `q044-pq-policy-dnscrypt.json` | `229e33c0d6b811869b1bd7a960dffe9c9a5a3597d108848eb15d0c2d85bc3837` |
| `q044-pq-policy-dnscrypt-release.log` | `c226752aeb7fd4c8f726398f4c57271b813839ebf2e08a9eb3e3055dc1ec63a2` |
| `q044-pq-policy-dnscrypt-check.log` | `ed01f6fead688ce18e2fd0b2b610ebd2a58eb5bb6f9505d7f333d1e52351a051` |
