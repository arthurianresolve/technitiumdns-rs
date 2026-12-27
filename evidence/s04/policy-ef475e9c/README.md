# Saved filtering checks on ef475e9c

MI-057 adds a [local command](../../../README.md#check-a-saved-filtering-policy)
and a [dispatcher method](../../../crates/tdns-engine/src/blocking/explain.rs)
under `S04-EXPLAIN-001` and `S04-EXPLAIN-002`. The control at
`d94a5088` exited 2 with daemon usage for `tdnsd policy check`. The new
command assumes an authority miss and checks the blocking configuration and
saved feed snapshots. It makes no prediction about local zone data, a separate
resolver ACL, upstream routes, DNSSEC, latency or the running daemon's cache.

## Independent observations

The [daemon tests](../../../crates/tdnsd/tests/blocking/check.rs) reuse the
original questions, rules and response captures. The original observation
covers DNS and app behavior. No corresponding Technitium CLI was measured.
This is a local extension with no DNS or v15 API contract change.

| Fixture | Observed result |
|---|---|
| [Core](../CORE-REPORT.md) | All eight cases matched the pinned block RCODE, answer and EDE counts. Two tied subscriptions became one after removal even on A replies with zero reports. Checks with detail disabled and enabled agreed. Saved file names, contents and modification times stayed fixed. |
| [Advanced](../ADVANCED-DAEMON.md) and [regex](../ADVANCED-REGEX-REFERENCE.md) | 22 domain/feed and 18 regex cases matched the selected group, block, exception or pass, and synthesized reply counts. Independent case expectations checked rule text, source kind and subscription ID even for identical answers and silent groups. |
| [Core and Advanced CNAME](../CNAME-POLICY.md) | The [engine replay](../../../crates/tdns-engine/tests/cname_policy.rs) checked all 44 original questions with the two ordered targets. The offline checks entered the injected resolver zero times. Subsequent dispatch entered it in 25 cases and skipped it in 19. All 44 complete client replies matched the original packets. |
| Additional CLI controls | DS network exceptions, listener-only blocks, SNI, HTTPS default and explicit ports, socket fallback, disabled groups, denied clients, UDP ANY, early CNAME termination, invalid arguments and missing, rejected or overdue feed files were exercised. These CLI controls do not establish live encrypted transport behavior. |

Default JSON omits group and rule text, feed IDs, peer and listener addresses
and query names. Detail mode reports only the matching rule, group and safe
subscription IDs in addition to the public fields. The URL and synthetic token
checks ran in both modes. Raw command lines can still be visible locally.
Missing or rejected feeds yield no verdict. Overdue valid snapshots remain
usable with a refresh-due count. Reads of separate feed files are independent.

## Network and build checks

The [Linux syscall check](../../../tools/reference/verify_policy_check_io.py)
ran twice with strace 6.13. Each pass traced 106 independent CLI executions,
including 77 successes, eight evaluation errors and 21 argument errors.
Only the runtime's local Unix socket pair appeared between each successful
exec and process exit. Both passes counted zero internet sockets and zero
upstream sends. The observer saw the harness bind a loopback socket. An
accept attempt found no pending feed connection. Missing control, missing
process, extra socket, send, clone and partial-exit mutations were rejected.
Raw traces, command lines and credentials are excluded from Git.

An earlier run overlapped workspace testing and used a different daemon digest.
The table covers only the two matching post-commit runs after a focused
rebuild. The default-feature test build used Rust 1.99.1 on Linux x86-64, a locked
offline dependency graph, incremental compilation off and test debug info
off. Both trials had identical executable digests.

| Input | SHA-256 |
|---|---|
| Cargo.lock | `63ed7dc4924a3141b4b4ef5469a08d4aa24cb9cd7838ca69c1a35eb7bcc5b9a4` |
| Blocking integration test | `7dabdf073aa2e4ee2f5860cfd6f0450834cea385dee3d1a40139d795a1434138` |
| tdnsd | `5af82c2c0b8d8f50710c752e164dea63adb042450c14cb0b2eaa61adb85fa86b` |

The implementation tree committed as `ef475e9c` passed 1,149 workspace tests
with zero failures and 16 ignored. Formatting, locked workspace build,
strict all-target Clippy and Rustdoc with warnings denied passed.

```sh
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_NET_OFFLINE=true
cargo +1.99.1 test --locked -p tdns-engine --test cname_policy -p tdnsd --test blocking
test_bin=$(cargo +1.99.1 test --locked -p tdnsd --test blocking --no-run --message-format=json |
  python3 -c 'import json,sys; print(next(r["executable"] for r in map(json.loads,sys.stdin) if r.get("executable") and r["target"]["name"] == "blocking"))')
python3 -B tools/reference/verify_policy_check_io.py "$test_bin"
PYTHONPATH=tools/reference python3 -B -m unittest tools/reference/test_policy_check_io.py
python3 -B tools/run_workspace_tests.py --workspace --no-fail-fast
```

## Compiled decision replay

The previous policy verifier stopped at the changed selector source.
Four locked MSRV test suites and separate instrumented test targets
on nightly-2026-11-09 ran the existing scoped checks at `ef475e9c`. Replaying
each retained profile set reproduced its JSON byte for byte.

| Suite | Observations | Candidate pairs | Controls rejected |
|---|---:|---:|---:|
| [IPv6 listener](advanced-select-ipv6-decisions.json) | 4 | 2 | 6 |
| [TXT and EDE reports](report-mode-decisions.json) | 16 | 4 | 4 |
| [CNAME rewrite](cname-guard-decisions.json) | 4 | 3 | 4 |
| [Forwarding](forwarding-decisions.json) | 8 | 4 | 8 |

Run the four [decision collectors](../../../tools/decision-coverage/README.md#s04-forwarding-suppression-and-precedence)
with a separate target for MSRV. Repeat each with `--replay` and its printed
directory. Check the pinned reports from the repository root with

```sh
PYTHONPATH=tools/reference python3 -B -c 'from pathlib import Path; from reviewed_evidence import verify_s04_policy, verify_s04_decisions; root = Path.cwd(); verify_s04_policy(root, verify_s04_decisions(root))'
```

These profiles exercise the prior decision scopes. The new CLI and rule
attribution branches have functional regressions only. Independent review
and structural coverage credit remain open. The full policy verifier still
requires the optimized feed replay against a fresh S03 daemon inventory.
The global verifier first stopped at the integrated forwarder's prior runtime
source. The [previous policy set](../policy-68dc24e0/README.md) retains its
producer identities and digest. No acceptance or deviation approval changed.
