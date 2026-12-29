# Native admission and cache state after the deadline-default change

The [hosted capture and retained-build audit](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52466724638/job/162308411365)
passed on `c2b04fd5b5ac7d75ec6f8b7456abe7e28bab9c2f`, including the
10,000/12,000 ms native defaults and the explicit regression-fixture windows.
The frozen original expectations, producer recipes and comparison rules are
unchanged. The Rust daemon runs independently of the original server.

| Record | Scope |
|---|---|
| [Admission](../s05/admission-cache-c2b04fd5/report.json) | Eight stock/observer trials, positive and negative suites, two repeats per variant, ten rejected mutation controls. |
| [Cache state](../s05/cache-state-c2b04fd5/report.json) | Thirteen schedules, 52 stock/observer trials, 72 daemon identities, 108 observer snapshots and five rejected snapshot controls. |

One stock build supplies both campaigns; its complete retained build record
is identical in the two reports. Both observers independently rebuilt all
repository packages, and their executable digests differ from stock and
each other. The hosted auditors checked retained artifacts before upload.
Local validators repeated the report checks and the complete verifier chains
preserve the earlier `27f3905a` cohort as a historical deadline profile.

| Executable | SHA-256 |
|---|---|
| Stock | `3fd24357338f0429f004e3c4c3026e77e703c3ca385fe77ed31fa66cffd71199` |
| Admission observer | `327605a42a9c8aeb4998780dd129bd8f0c36ef8f0378fb25466e70822b550592` |
| Cache-state observer | `798c227a51d082f2ae950be66355b60a9a44a3191c5d46953075f28b0b977ed1` |

The downloaded artifact `18122556567` matches GitHub's archive digest
`231915fd6490431ecdb41c82d959e2142349a8c37d83269d584fb610a16d3e6b`.
The unchanged admission and cache-state report bytes hash respectively to
`977fd1cc1671e0a08ce55b01f2b58606fa2b1491af50e86b412a347f48a06182`
and `00f14fdbd7c792784d34b0d446d31b97473513bee97f2a57d236c9965f983cd7`.
Only normalized synthetic observations are committed; raw captures, build
logs and binaries remain outside Git.

These are nonvalidating UDP-client observations, including the cache
suite's UDP-to-TCP fallback. Stock emitted no private observer markers;
positive observer snapshots establish the cache-state measurements.
Representative load, exact default-expiry boundaries, original worker
lifetime parity, accepted MC/DC, independent review and S05/S06 acceptance
remain open. Installing the reports alone advances no campaign baseline.
