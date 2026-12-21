# DNSCrypt decision evidence at `37ae958`

[DNSCrypt decision CI](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50812691021) stopped at the freshness check for both the protocol and administration sections. The [signed CNAME denial correction](../s05/PQ-DNSSEC-POWERDNS-RECURSOR.md) changed the vendored Hickory network crate included in both input digests.

The [replacement report](decisions.json) was captured at `37ae958160dd81e685c5fbfa251c523d860c9a4f` on Linux x86_64 with Rust 1.99.1 and locked offline dependencies. Disposable release-profile cases ran with and without instrumentation. All 57 protocol and 18 administration decision sites, event digests, compiler identity and observation rules match the [preceding capture](SOURCE-REFRESH-1D1E804.md). Source-input, workspace and executable digests changed. The updated mapping applies to the observed sites. Release MC/DC inventory and independent review remain open. [Decision gaps](DECISIONS.md)

A separate disposable release-profile replay reproduced both sections. Freshness, the input-boundary controls and the historical paired-sample integrity check also passed.

```sh
RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --release
RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --release --check
python3 -B tools/decision-coverage/dnscrypt.py --freshness
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
python3 -B tools/transport/dnscrypt/paired.py evidence/dnscrypt/paired.json --check
```
