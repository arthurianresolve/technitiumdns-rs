# DNSCrypt decision source refresh at `fc8a9ac`

Status: full release-profile capture, independent replay and source-boundary
controls passed. **Release MC/DC, independent mapping review and S05/S06
acceptance remain open.**

## Inputs and correction

Runtime candidate: `fc8a9ac3758c33ec20b2a34483f25c8d15ce72a1`. This checkout
also preserves the `1504e6d` Pi-hole planning supplement. The runtime crate
sources, vendored code and original expectations were not changed by this
refresh. The workspace lockfile SHA-256 is
`cd3277e90a543a50283061e3cda867e3532da5d5315282f66e2fe3deae85e736`.
The tested collector SHA-256 is
`1500624f136fab4bbcf94bd5b67c2bb1a977fc6559a1d0177a5cfc21c81ca157`.

The preceding record described the `049ffb3` inputs and became stale after
runtime and dependency changes. Reproduction of the old collector stopped
before compilation because its disposable workspace omitted
`vendor/hickory-proto/Cargo.toml`. The collector now copies both patched Hickory
packages and hashes their 132 Rust source files and two package manifests in
both decision sections and full workspace provenance. The two vendor-change
controls require each section and workspace digest to change independently;
the five existing controls retain their original expectations. The CI path
filter watches both vendored trees. This adds no optional dependency or tool to
the daemon, and leaves the host default toolchain unchanged.

## Observed results

On Linux x86_64 with Rust 1.99.1 and locked offline dependencies, a full
release-profile capture compiled and executed both uninstrumented and
instrumented test binaries. A separate disposable `--release --check` run
reproduced both reports. Protocol retained all 57 site maps and its event
digest; administration retained all 18 site maps and its event digest. The
compiler, profile and DC-TRACE-2 rule are unchanged. Only source-input,
workspace and executable digests changed. No new condition independence or
coverage percentage is claimed.

Seven input-boundary controls pass: resolver-only, DNSCrypt server,
administration, lockfile, copied fixture, vendored protocol and vendored network
source. The source-freshness preflight passes both sections. These controls
check input attribution; they do not supply MC/DC credit. Project-owned
vendored modifications have separate
[critical scope obligations](../../technitiumdns-rs/Technitium-Rust-Decision-Coverage.md#project-owned-vendored-changes).

## Reproduction

Use a disposable checkout of this revision, with the locked dependencies
available. Keep temporary builds and local output ignored:

```sh
mkdir -p .reference/plan-state/tmp
python3 -B tools/decision-coverage/dnscrypt_freshness_test.py
python3 -B tools/decision-coverage/dnscrypt.py --freshness
TMPDIR="$PWD/.reference/plan-state/tmp" RUSTUP_TOOLCHAIN=1.99.1 \
  python3 -B tools/decision-coverage/dnscrypt.py --release \
  > .reference/plan-state/decisions-capture.json
TMPDIR="$PWD/.reference/plan-state/tmp" RUSTUP_TOOLCHAIN=1.99.1 \
  python3 -B tools/decision-coverage/dnscrypt.py --release --check
```

A changed source input requires another full capture and independent replay.
Replacing digest strings alone does not establish evidence. Preserve the prior
records in Git history. Reconcile source and compiled sites, skipped-input
proofs and the release denominator before accepting structural coverage.
Independent interoperability, compatibility decisions and integrated
acceptance remain separate gates. CI on the committed refresh remains to be
observed.

## Retained local records

These files stay ignored under `.reference/plan-state/` in the verification
worktree. Only reviewed synthetic summaries are committed.

| Record | SHA-256 |
|---|---|
| `collector-before.log` | `e9081360ef3d7f9aaf0476ae0a3418f1f2c7ab076f7ff763af15d6b428e7f516` |
| `decisions-before.json` | `9631b3882be47e9c299547bc6bf00fb0a5223f182c1ad619d85bb0f1378d743e` |
| `decisions-capture.json` | `b03ab5ca357dca86d0fc3afe510268e75f8c65c79b1d18ff784ae74cc8a3330a` |
| `decisions-capture.log` | `8e1a853b31e7ed7c5fda1e1feea19a37ff3110552b23eeb218743461bca55402` |
| `decisions-check.log` | `d9ac029441fcd0c511a91b91f945d1bc76ab95862af472d6b5060fd9565121ae` |
