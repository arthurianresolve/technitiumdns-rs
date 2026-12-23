# CLI configuration guards and source-ordered loops

The [CLI report](cli.json) records 43 synthetic configurations, each executed
twice on the pinned instrumented `b83dc4c1` daemon and twice on the packaged
Rust 1.99.1 daemon: 172 fresh processes and 86 isolated profiles. Every result
matches the [independently authored inputs and expectations](../../../tools/reference/s03_cli_cases.py).
The [collector](../../../tools/decision-coverage/s03_cli.py) checks both executable
digests, uses a fresh network namespace, binds loopback ephemeral ports and
waits for complete readiness before controlled SIGTERM shutdown.

Assertions cover rejection text and exit status, optional configuration
selection, readiness and bounded shutdown. The forwarding fixtures use a
synthetic UDP route. CA-path, DoH-reuse and padding cases exercise argument
dependencies; their protocol behavior has separate encrypted-route evidence.
The state-only fixture contains a synthetic committed generation-one manifest.
Its separate empty-state control verifies the required startup rejection.

The [shared measurement replay](shared-measurements.json) now checks all
1,110 profiles, including the previous 1,024. It verifies raw counter layout,
control-flow hashes, record multiplicity and function entries against the
same linked executable. The CLI raw replay reproduces its report byte for byte.
Separate primary and transport exports also match the collector's combined
export for native startup and early-rejection controls.

## Candidate condition pairs

The [CLI pair definitions](../../../tools/reference/s03_cli_pairs.py) add 26
shared candidates. Sixteen affect declared S03 scopes; the ten S05 candidates
retain their own scope labels. All candidates and observer qualifications
remain pending independent review.

| Source guard | Shared slots | Observations and fixed inputs |
| --- | --- | --- |
| Backoff, health, DoH reuse, padding and CA forwarding dependencies | `590.0`–`591.0`, `595.0`–`600.0`, `605.0`–`606.0` | Feature/path absent, feature/path present without forwarding, and present with forwarding. Pure optional-argument values establish skipped completions. |
| SIEVE and stale peer dependencies | `592.0`–`594.0`, `622.0`–`624.0` | Feature absent, missing peers, and each eligible peer configuration separately. Preserve the other peer's presence value. |
| Request timeout bound | `588.0` | 1000 ms passes; 99 ms and 60001 ms produce the prescribed range rejection. |
| Proxy waiter presence, TCP-listener requirement and waiter bound | `601.0`, `603.0`, `604.0` | Optional waiter absent/present, missing versus configured proxy TCP, and one waiter against one versus two peer slots. Proxy UDP stays absent. |
| Native mode in argument validation and startup | `607.0`, `609.0`, `660.0`, `662.0` | Vary resolver-only and state-only options independently against the basic DNS command. Other native options stay absent. |
| Argument iteration and service drain | `554.0`, `669.0` | First successful versus final terminating evaluation of a singleton while-let, with exact source-order totals in both distinct cases and trials. |

Case identities use `S03-CLI-` plus the uppercase report key with `/` replaced
by `-`, for example `S03-CLI-NATIVE-RESOLVER` and
`S03-CLI-DOH-REUSE-MISSING`. The report, source classification table and pair
ledger link these cases to the actual compiled condition occurrences.

For `554.0`, the basic command has two value-taking options and the timeout
command has three. Their measured triples are `[2,1,1]` and `[3,1,1]`:
successful evaluations, terminating evaluations and function entries. Neither
command takes a help/error return inside the argument loop. Its first false
evaluation terminates that loop, fixing the last invocation's identity.

For `669.0`, both commands start admin, TCP and UDP services. Controlled
SIGTERM precedes the three joins; both measured triples are `[3,1,1]`.
The first successful join and final empty-set evaluation form endpoints from
distinct passing cases. The source verifier additionally requires an actual
while condition for either ordered-loop proof. It rejects assigning such a
proof to an if-let guard. Pattern observer qualification remains open.

All ordinary guard pairs require one function entry and one target evaluation
per case in each trial. The two ordered-loop pairs require their exact totals
and invocation identities. These are disjoint from the primary and transport
supplement slots. The complete release denominator remains unresolved.

## Initial fixture correction

The initial state-only fixture created no committed generation. Its readiness
assertion failed. An isolated packaged-daemon probe reproduced exit 1 and
`tdnsd: authority state has no committed generation`, matching
[`authority::load`](../../../crates/tdnsd/src/authority.rs#L160).
The corrected positive fixture seeds generation one; the empty-state case
retains the rejection in both builds and trials.

The retained initial case and collector sources match the digests recorded
before the failed attempt. Raw data stays in the private `.reference` archive.

| Retained artifact | SHA-256 |
| --- | --- |
| `cli-initial-empty-state.log` | `65b878dcce66738b915bcfd9929d1a134f95e3e36345936d1529adcac9118af4` |
| `cli-state-before.json` | `c10834cf7198df41172611ecbe71604f6b430184a63aca4d423fb332dedb888f` |
| `cli-initial-case-inputs.py` | `52cfe3beb22d1e411d3cfd599b52cd82e0a64675cddc312a85a60a1ad9affd97` |
| `cli-initial-collector.py` | `06f1606c8a545387b0a17c1285c60db9fa1935b0d3b2b30ba3a98af3a0998ed5` |
| Corrected `cli-capture.log` and `cli-replay.log` | `5d374d4bbf6d0669e385195b7fe818bae6549360973a364f367985a0e802550f` |
| `cli-shared-measurement.log` | `9db054837a9d8dd24ec6de52fb7ed7213e3460c0323a0ac5a138e011310b5343` |
| `cli-export-parity.log` | `3941014f579be5d3ffc75c8907cf36a7ca449a4e1d78bb0c8f4fc0c5845fa1da` |

## Reproduction

Use the pinned executables and a work directory containing byte-identical
map, transport, linked-counter and case reports. Initial capture creates a
new `cli` subdirectory. Raw profiles and ordinary outcomes are retained there.
The full shared replay also needs the other retained suite profiles.

```sh
unshare -Urn python3 -B tools/decision-coverage/s03_cli.py \
  "$instrumented" "$packaged" "$work"
python3 -B tools/decision-coverage/s03_cli.py \
  "$instrumented" "$packaged" "$work" --replay
python3 -B tools/decision-coverage/s03_shared_measurements.py \
  "$instrumented" "$work"
python3 -B tools/reference/verify_current_transport.py
```

The nine CLI verifier controls reject changed provenance, missing cases,
reused profiles, altered outcomes in either build or trial, invalid/Boolean
counter values, missing function entries, counterless observations and scope
or approval promotion. Loop controls reject a missing or changed evaluation,
an absent terminating observation and a second function entry in either trial.
All 51 focused CLI/shared/source controls pass. On
`73bcf9087beda96550a720cb124c47029e9933f4` plus this increment, all 664 offline
evidence tests pass after integrating the incoming S05 expiry evidence.
The runtime Rust source, root lockfile and executable inputs are unchanged.
