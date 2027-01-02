# S01 pre-acceptance review

Codex reviewed the Linux x86_64 Rust workspace at
`cb4080e6abee4b2fb17fec6b788365a38122d7c8`. The review completed on
2027-01-01 UTC, before the user granted acceptance later that day, after the
hosted checks passed.
Its Cargo lockfile SHA-256 was
`809ba79569a2531d7ab7bfeaf024e7fa84c4e91482d97239169c47edae0ab845`.
The reviewed [S00 acceptance](../s00/review-2026-12-15/ACCEPTANCE.md) binds
the immutable TTL fixture. The workspace uses the default feature set on
Rust 1.99.1 and does not invoke the reference runtime.

| Gate | Observation |
| --- | --- |
| Workspace and MSRV | Cargo build, fmt, Clippy and tests passed under the explicit 1.99.1 toolchain. All members inherit the edition and MSRV. |
| Offline replay | The Rust reader matched 24/24 cached reference outputs. It rejected stale expected bytes, invalid types, unapproved exception categories and all four comparator controls. This exercises the reader. |
| Q008 | In the synthetic REFUSED scenario, `S01-EVIDENCE-001` matched complete zero, `S01-EVIDENCE-002` reported an interrupted window, and `S01-EVIDENCE-003` reported a missing observer. Either incomplete verdict leaves the zero-call assertion unverified. A positive measured count refutes zero even in an interrupted window. Reviewed answer r2 applies to the offline evidence check. The real dispatcher is due in S03. |
| Lifecycle | The tests verified a loopback default, rejection of wildcard and public configuration, a 2048-byte read budget, admission after one of 32 connection slots clears, and bounded SIGTERM with an incomplete client. The daemon has a three-second connection deadline and 250 ms drain budget. |
| Linux test bundle | Built twice and compared byte for byte. Extracted binary reported version 0.1.0 and dynamically linked only to the observed Linux / C runtime libraries. Tar SHA-256 was `7ea5ef8a425f3f0ae3efb6f0f1bc2f73a5350d3e1095881053ead66cbb7b68f7`. |
| Dependency audit | The initial lock included yanked `pin-project-lite` 0.2.17. Updating to 0.2.19 cleared the audit with `--deny warnings`. |
| Plan CI | The offline API checker passed locally with 287 pairs and one fallback. The same step passed in the hosted MSRV job, alongside offline build, test, lints, evidence verification and Linux package smoke. The initial HTTPS push was rejected because its OAuth credential lacked workflow scope. The GitHub connector published the exact commit by fast-forwarding `dev`. [Hosted Verify run](https://github.com/arthurianresolve/technitiumdns-rs/actions/runs/49640150220) |
| Decision measurement | The optional standalone job ran 18 isolated Rust examples. Fifteen had expected per-case branch paths. Three pattern cases passed functionally with no condition map. LLVM exported no native MC/DC records. The record format and limits are documented in the probe README. Candidate MC/DC is unmeasured. |

Observed commands from the workspace root:

```sh
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 build --workspace --locked --offline
cargo +1.99.1 clippy --workspace --all-targets --locked --offline -- -D warnings
cargo +1.99.1 test --workspace --locked --offline
cargo +1.99.1 audit --deny warnings
cargo +1.99.1 run -p tdns-testkit --locked --offline -- .reference/evidence/capture-b.jsonl
python3 tools/check_api_plan.py
python3 tools/reference/verify_evidence.py
CARGO_NET_OFFLINE=true python3 packaging/linux/package.py
bash tools/decision-coverage/probe.sh nightly-2026-11-09 .reference
```

The first process smoke test detected an invalid header separator in the health
response. The corrected test passed with the full readiness, size limit and
shutdown checks. The first compilation also detected an unsupported hexadecimal
formatting trait in SHA-256 0.11. The reader now explicitly encodes the 32 digest
bytes and checks the exact expected digest. There are no approved deviations.

S02 can proceed using the accepted S00 baseline. The maintainer must revisit
this gate if the MSRV, fixture identity, resource contract or observer changes.
DNS wire compatibility, real dispatcher observations and critical MC/DC
remain outside this review.

## Resource-report extension

The opt-in resource report changes the resource and diagnostic contract covered
by this historical review. S01 is reopened for Q046. The earlier acceptance
remains evidence for its recorded revision; it does not approve the extension.
The [implementation evidence](../material-improvements/README.md) records the
ownership, cancellation, signal-compatibility and shutdown checks. Current
candidate verification and independent review remain required.
