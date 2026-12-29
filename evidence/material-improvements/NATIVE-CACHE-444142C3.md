# Native admission and cache state after the shared waiter response margin

The [hosted capture and retained-build audit](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/52468755081/job/162315183100)
passed on `444142c356ba9d85442a23d64db9125877499481`, including the
10,000/12,000 ms native defaults and the explicit regression-fixture windows, plus the configured-forwarder response reserve.
The frozen original expectations, producer recipes and comparison rules are
unchanged. The Rust daemon runs independently of the original server.

| Record | Scope |
|---|---|
| [Admission](../s05/admission-cache-444142c3/report.json) | Eight stock/observer trials, positive and negative suites, two repeats per variant, ten rejected mutation controls. |
| [Cache state](../s05/cache-state-444142c3/report.json) | Thirteen schedules, 52 stock/observer trials, 72 daemon identities, 108 observer snapshots and five rejected snapshot controls. |

One stock build supplies both campaigns; its complete retained build record
is identical in the two reports. Both observers independently rebuilt all
repository packages, and their executable digests differ from stock and
each other. The hosted auditors checked retained artifacts before upload.
Local validators repeated the report checks and the complete verifier chains
preserve the earlier `27f3905a` and `c2b04fd5` cohorts as historical deadline and response-margin profiles.

| Executable | SHA-256 |
|---|---|
| Stock | `babfeaee19865fb1d8d7c7b913781d09aa32f62e6e49a0637206dfcd5e6df55e` |
| Admission observer | `5076befd592a37ed5918eb7c749049ba68249561228ca43dc0d73ce2c7b5d8c4` |
| Cache-state observer | `191c37c07051ed5f21d232bf23cfc46f7f81fc0eb7bbecf4c24b263298983aec` |

The downloaded artifact `18123755217` matches GitHub's archive digest
`5c1de3e0658cef6a1c31c5245c903843b1e858bcf6631bf52281743a35d19fb1`.
The unchanged admission and cache-state report bytes hash respectively to
`e71b2557f2c696a8f5e52db93c3c2a8bce1c2fb1d9aad2d1115097fcc34767a6`
and `a8593daf015306f420108b08e03c20601e947978a382ec766989c0e977a61e62`.
Only normalized synthetic observations are committed; raw captures, build
logs and binaries remain outside Git.

These are nonvalidating UDP-client observations, including the cache
suite's UDP-to-TCP fallback. Stock emitted no private observer markers;
positive observer snapshots establish the cache-state measurements.
Representative load, exact default-expiry boundaries, original worker
lifetime parity, accepted MC/DC, independent review and S05/S06 acceptance
remain open. Installing the reports alone advances no campaign baseline.
