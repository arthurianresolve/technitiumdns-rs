# DNSCrypt decision source refresh after wildcard UDP support

The OxiDNS-inspired runtime change at `eb03567478c2cf2c140619cef06a378ed0d1ad6f` changed the root lockfile and shared UDP ingress. Both changes are inputs to the [DNSCrypt decision record](decisions.json), so the prior source digests became stale. The separate resolver-spike lockfile was also updated to include `nix` and `memoffset`; its locked fetch passed.

On Linux x86_64 with Rust 1.99.1, the project-owned collector built disposable uninstrumented and instrumented release-profile cases for the protocol and administration sections. Review against the previous record found the same 57 protocol sites, 18 administration sites, event digests, compiler, profile and DC-TRACE-2 rule. Source-input, workspace and executable digests changed. A separate disposable `--release --check` run reproduced both reports. Freshness, input-boundary controls and the historical paired-sample integrity check passed. This refresh adds no MC/DC credit or independent review approval.

```sh
RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --release
RUSTUP_TOOLCHAIN=1.99.1 python3 -B tools/decision-coverage/dnscrypt.py --release --check
python3 -B tools/decision-coverage/dnscrypt.py --freshness
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
python3 -B tools/transport/dnscrypt/paired.py evidence/dnscrypt/paired.json --check
cargo +1.99.1 fetch --manifest-path tools/resolver-spike/Cargo.toml --locked
```

Only the reviewed synthetic report is committed. Raw files remain under `.reference/dnscrypt-refresh/`.

| Record | SHA-256 |
| --- | --- |
| Previous `decisions.json` | `1690b8c8ceef1e93aec94f29201013827e6910c510f577dbac556b6b60bcfd9f` |
| Primary raw capture | `7691e08ec271a8e11fc0651ade531a33ed125cd46c5dfcee082a68231bd9d0de` |
| Reviewed `decisions.json` | `ab7940b454677a80b8495c6e6c15b99c3d71f1f3654afd07e09eda29cebde74b` |
| Primary capture log | `87323f11023d4bdc24b0bd7e26ad85dfd85f2c2ddc7a5d0e4c936ce18797e75a` |
| Independent replay log | `d48afc773bc563f252da3a70d6b648d36b533f40f1038eceecea3d69499da6a7` |
