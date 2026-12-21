# DNSCrypt decision source refresh at `63c8e81`

The [decision report](decisions.json) was captured from committed source
`63c8e81` with Rust 1.99.1, locked offline dependencies and the release
profile. The [preceding `f13be0b` record](SOURCE-REFRESH-F13BE0B.md) remains
historical. The algorithm-19 source and dependency changes invalidated its
decision-input digests.

The [failed CI run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/50718605709)
also exposed a collector boundary error: generated Rust files under a
vendored `target` directory entered the input digest, although disposable
builds exclude that directory. Commit `63c8e81` excludes build artifacts
consistently. A generated-file control fails before the correction and
passes afterward; tracked vendored source and manifest controls still reject
changes. The failure log remains in
`.reference/q044-mtl-dnscrypt-boundary-before.log`.

The full capture compiled and executed uninstrumented and instrumented
protocol and administration binaries. All **57 protocol and 18 administration
sites**, event digests, compiler, profile and DC-TRACE-2 rule match the previous
report. Both source-input and workspace digests changed. Administration
executable digests changed; protocol executable digests did not.

A separate disposable `--release --check` build reproduced both reports.
That replay included the later `edd819d` cache correction, outside the
decision-specific inputs. The report's full workspace digest remains
attributed to the primary `63c8e81` capture. Source freshness and all seven
input-boundary controls pass. This adds no MC/DC coverage, independent
engineering approval or integrated acceptance.

## Reproduction

```sh
mkdir -p .reference/dnscrypt-decision-runs
TMPDIR="$PWD/.reference/dnscrypt-decision-runs" RUSTUP_TOOLCHAIN=1.99.1 \
  python3 -B tools/decision-coverage/dnscrypt.py --release
TMPDIR="$PWD/.reference/dnscrypt-decision-runs" RUSTUP_TOOLCHAIN=1.99.1 \
  python3 -B tools/decision-coverage/dnscrypt.py --release --check
python3 -B tools/decision-coverage/dnscrypt.py --freshness
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
```

Only the reviewed synthetic report is committed. Retained raw records under
`.reference/` have these SHA-256 digests:

| Record | SHA-256 |
|---|---|
| `q044-mtl-dnscrypt-decisions-before.json` | `b5a4ac7acd3cb518feaa2690e1bf742b6eb1e6b619d38dd2ea88ee04a62c297e` |
| `q044-mtl-dnscrypt-decisions.json` | `6893ea6a17462068b495395760112ff9330b97475212f83bdf612b033b1621ae` |
| `q044-mtl-dnscrypt-release.log` | `16ab6d54e97fe3592ca5f799f74710481d63dfb54e9c7b7e43b5fe0960137134` |
| `q044-mtl-dnscrypt-check.log` | `91dcf44dcbec015f476d81b59926f8873bfa65a6cad211cb9cfcb750b44edd9c` |
