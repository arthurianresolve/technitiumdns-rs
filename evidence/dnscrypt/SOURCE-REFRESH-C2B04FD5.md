# DNSCrypt release decision refresh after the deadline-default change

The [hosted capture and independent rebuild](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52466724593/job/162308411370)
passed at `c2b04fd5b5ac7d75ec6f8b7456abe7e28bab9c2f`. Each invocation
built and ran separate plain and instrumented protocol and administration
tests with locked offline Rust 1.99.1 release builds. The second invocation
of `python3 -B tools/decision-coverage/dnscrypt.py --release --check`
reproduced both reports.

The [replacement record](decisions.json) was copied unchanged from artifact
`18122142706`. Its SHA-256 is
`e4dc5de2bb42ef70fb9d8dac42d84b85320093652ed17b883108f9b69baed391`.
The downloaded archive matches GitHub's digest
`9f14d353424bcf05f4ad175a4c58b781ea2ca454631d110248045a0569f1f57e`.
The [previous record](SOURCE-REFRESH-4C12875B.md) remains in Git history.

| Observation | Result |
|---|---|
| Protocol | All 57 site maps, event digest and executable digests unchanged. |
| Administration | All 18 site maps and event digest unchanged; both executable digests changed following the daemon default edit. |
| Administration input digest | `cd5b9525dbcb09e49aa573c636c464d4c59570ac14b2dea6fe824f870a6316d3` |
| Wider workspace digest, both sections | `eda6886e881c726efe884dae6ac96af7859a4879a971d656510a30cdec2424ce` |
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
