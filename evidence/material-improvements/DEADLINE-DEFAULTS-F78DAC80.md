# Deadline defaults at `f78dac80`

The runtime changes at `0289c6d0` and `f78dac80` align the configured native
iterative client/listener window with the retained original profile. They
also change the daemon's defaults beyond that one measured profile.

| Setting | Earlier Rust value | Intended Rust value |
|---|---:|---:|
| Native client deadline | 2,500 ms | 10,000 ms |
| Native shared-worker lifetime | 4,000 ms | 12,000 ms |
| Daemon DNS listener deadline | 3,000 ms | 10,000 ms |
| Maximum accepted native client deadline | 2,900 ms | 30,000 ms |

The native peer budget reserves its existing cleanup margin, producing
11,750 ms at the new worker default. Configured worker and caller budgets
remain separate; accepting a longer caller budget does not force the worker
to run until that budget expires.

The [retained original iterative observations](original-resource-reporting/observations.json)
declare a 10,000 ms client window. The [Q046 pair at `f78dac80`](candidate-resource-comparison.json)
uses 10,000 ms for both native and listener deadlines and holds a terminal
reply beyond the former 2,900 ms cap before successful rejoin. It retains
13 mapped fields and 43 candidate/14 original rejection controls. This
supports configured-window compatibility and the long-hold regression.
It does not measure exact timeout expiry at ten seconds, establish an
equivalent original shared-worker lifetime, or cover the full default
deadline matrix across transports.

The [configuration regression](../../crates/tdns-resolver/src/config.rs),
[daemon checks](../../crates/tdnsd/src/main.rs) and
[Q046 integration test](../../crates/tdnsd/tests/q046_resource_comparison.rs)
exercise the intended settings and held-reply behavior. The compatibility
register records `S01-RESOURCE-CLIENT-DEADLINE` as pending independent review,
including the original-evidence gaps and the longer worker-retention policy.
No performance or accepted MC/DC credit is assigned by these checks.

This changes the complete runtime snapshot. The successful runtime job at
`c05032b7`, the forwarding repeats at that revision, and the admission/cache
captures at `27f3905a` retain their earlier-source scope. They must not be
promoted to current-source evidence by changing only their hashes or
baselines. New native-route and native-cache captures are required. Their
workflows now trigger on runtime-source changes and replace obsolete pending
captures for the same branch, while preserving immutable per-commit reports.

## Controlled fixture follow-up

The full hosted runtime job `162293496590` at `be80250a` exposed five
forwarding-sharing regressions: the new listener default outlived the
explicit forwarder's worker, producing SERVFAIL without the expected
client-wait EDE. A local repeat also reproduced the native plain-retry
watchdog expiring before its newly lengthened peer budget. The before logs
remain in the development-only `.reference/build-overlay/` directory.

Commits `20cff029` and `8ba2e0d4` restore explicit fixture budgets. The
sharing listener window is 3,000 ms, before the existing 4,000 ms forwarder
expiry. The mixed-case fixture retains its one-second stagger; the EDNS
fixtures retain their independent input staggers. These candidate schedules
exercise response, EDE, question-case, address isolation and worker reuse;
they do not claim timing equality with the original 1,000 ms client window
and 400 ms stagger. Native resource fixtures explicitly use 2,500/4,000 ms
client/worker budgets and a 3,000 ms listener window. No expected responses
or sharing assertions were weakened.

At reconciled revision `c2c355bd`, the locked offline Rust 1.99.1 run in a
private network namespace passed all 62 `forwarding_config`, 20 `process`
and seven `transport_counters` tests, including the six reproduced failures.
The test command was `cargo +1.99.1 test --locked --offline -p tdnsd --test
forwarding_config --test transport_counters --test process`. Rustfmt, the
offline API plan, the migration plan (49 questions, 120 deviations and 61
decision areas) and actionlint for all three capture workflows passed.
These test-file changes require fresh Q046 source binding even though the
production runtime is unchanged.
