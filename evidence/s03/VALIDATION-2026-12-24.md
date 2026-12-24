# S03 operational extension validation

Validation on 24 December 2026 used Rust 1.99.1, the committed lockfile,
Linux x86_64 and offline builds. The admission implementation was published at
`f621db4c`, then merged with concurrent evidence changes at `6c48161d`.
The later verifier changes are at `59bc1019`. The UDP experiment identifies
its modified source separately through exact path digests in its report; it
changes no production transport behavior. No historical coverage was transferred.

| Check | Result |
| --- | --- |
| `cargo +1.99.1 fmt --all -- --check` | Pass |
| Strict workspace/all-target/all-feature Clippy, locked/offline | Pass |
| Default workspace tests, locked/offline | 1,038 passed, zero failed, 16 ignored, 91 targets |
| DNSCrypt-enabled daemon suite, locked/offline | 161 passed, zero failed, four ignored, 16 targets |
| Workspace build, locked/offline | Pass |
| Six affected reference-checker modules | 93 tests passed, including five default current-source rejection controls |
| Existing TLS policy/identity cases | Four passed; first-flight limitation remains observed |
| Encrypted release pressure | Two observer controls and all four isolated protocols passed; [fairness record](CLIENT-FAIRNESS.md) |
| UDP adapter trial | 24 zero-exit processes, seven response-observer controls and 14 report mutation controls; [evaluation](udp-batch-evaluation/README.md) |
| API plan | 287 pairs, one fallback, 62 matching client paths, two variants and eight scenarios consistent. Optional upstream/client source comparisons were not run for these transport changes. |

Build/test commands used `CARGO_INCREMENTAL=0`,
`CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_PROFILE_TEST_DEBUG=0`; the optimized
experiment used its separately recorded release command. Raw test and build
logs are retained under ignored `.reference/s03-final-*`,
`.reference/client-admission-*` and `.reference/tls-first-flight-refresh.log`.
The functional suites include the final handshake-stall regression.

After merging concurrent evidence changes from `8a02cd07` at `7c614b6e`, all
seven affected checker modules passed 110 tests. The incoming native-integration
checker already separates archived observations from current-runtime credit.
The merge changes evidence and tools only; it adds no production Rust change.

The [1773846f inventory refresh](current-refresh-1773846f/README.md) subsequently
passed exact raw reconstruction, 25 parser tests, nine ELF-reader tests and
15 inventory rejection controls. The expanded scoped checker suite passed 134
tests, including all three multi-interface UDP records. A new ordinary MSRV
campaign passed 16 replies after client admission, both completion orders,
scoped IPv6 identity, policy isolation and exact UDP counter deltas. It grants
functional credit for that schedule only; source classification, isolated
condition pairs and independent review remain open.

The complete earlier reference-checker discovery was not a pass: 1,051 tests
reported 228 failures and 58 errors, including stale source-region, observer
and runtime bindings. At that checkpoint, the default verifier
stopped at the stale waiter retry report.

The [checker repair](EVIDENCE-QUALIFICATION.md) restored the historical tests
without relaxing current-source checks. The [waiter retry refresh](../s05/waiter-retry-deadlines-admission-refresh/README.md)
now passes. The [integrated evidence gate](../s05/COMPATIBILITY-ADJUDICATION.md#current-source-freshness)
still rejects the older `68700e9a` runtime. The [listener observations](listener-socket-pairs/README.md)
and [admission cases](client-admission-cli/README.md) each supply four candidate
pairs pending independent review. The [later UDP reply evaluation](udp-reply-evaluation/README.md)
and [concurrent receive trial](udp-reply-evaluation/CONCURRENT.md) both
retained the existing production path.

With the [forwarder replay checks](../s05/ETCHDNS-FORWARDING.md#release-replay-at-056dcffc)
included, the full reference checker suite passed 1,166 tests. The archived
daemon verifier also passed in a clean `28f672ad` checkout. Its ledger
remains historical. The live integrated check still stops at the runtime
guard described above.

S03 remains open. Required work includes refreshed source-pinned integrated
replays, actual current-build critical decision inventory/mapping and isolated
pairs, complete denominator reconciliation, original comparisons and independent
review, including Q045. The historical 265 candidates/125 open primary slots
are historical counts; they do not measure the new admission or lifecycle code
or establish an overall MC/DC percentage. TLS adoption awaits suitable released
upstream support. UDP production optimization is deferred by the measured trial.
