# DNSCrypt release decision refresh after the shared waiter response margin

The [hosted capture and independent rebuild](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52468761410/job/162315185235)
passed at `444142c356ba9d85442a23d64db9125877499481`. Each invocation
built and ran separate plain and instrumented protocol and administration
tests with locked offline Rust 1.99.1 release builds. The second invocation
of `python3 -B tools/decision-coverage/dnscrypt.py --release --check`
reproduced both reports.

The [replacement record](decisions.json) was copied unchanged from artifact
`18123460639`. Its SHA-256 is
`78755b5bb7c16d9942d3ddcdcf9fdd41c1bf1fc43a30a8dced219f34a275e273`.
The downloaded archive matches GitHub's digest
`3adb656308300163b168e0bbfba4a46181ee8d533cdd39b6d8c53c60f1ec8237`.
The [previous record](SOURCE-REFRESH-C2B04FD5.md) remains in Git history.

| Observation | Result |
|---|---|
| Protocol | All 57 site maps, event digest and executable digests unchanged. |
| Administration | All 18 site maps and event digest unchanged; both executable digests changed following the response-margin edit. |
| Administration input digest | `3484b776ed16bc288e525ba393bc0820b847395b56ccaa1f5deffd902f623cb2` |
| Wider workspace digest, both sections | `4b83a6be9a4dbe0f265ac7c4dc0f9deac33188942bf7d6fea352d036abf45c2e` |
| Build separation | Plain and instrumented executables differ in each section. |

The Rust compiler, capture script, lockfile, release profile, rule and
protocol inputs are unchanged from the earlier refresh. Local
`--freshness` and source-boundary rejection controls pass. The update is
supported by new execution and independent rebuild, including the changed
administration binaries. Raw build logs and binaries remain outside Git.

These are source-site mappings and observed condition samples. They do not
establish accepted compiled-occurrence MC/DC, a release-wide denominator,
cross-transport deadline parity or slice acceptance. Independent review
and the wider ownership obligations remain open.
