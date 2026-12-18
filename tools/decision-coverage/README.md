Run `bash tools/decision-coverage/probe.sh nightly-2026-11-09` with that nightly's
matching `llvm-tools` component installed. The optional GitHub workflow invokes
the same script by hand. The required MSRV workflow has no instrumentation.
The probe compiles separately into a new directory and collects one raw profile
per case. Check `checked.json` for the functional and branch-path results.
The hand-reviewed vectors in `cases.tsv` apply to this probe only.

Use these fields when recording project decisions:

| Record | Fields |
| --- | --- |
| Build | Candidate and source-map digests, executable digest, compiler and collector identity, target, features, optimization, test runner and rule version |
| Decision | Stable ID, revision, requirement ID, source range and symbol, ordered condition occurrences and polarity, short-circuit edges, support or exclusion reason |
| Evaluation | Build, decision and case IDs, distinct evaluation ID, passing required assertions, provenance for every condition occurrence and output, profile digest |
| Pair | Build and decision IDs, rule, target condition, two passing evaluations, fixed-input evidence for non-targets, verdict and rationale |
| Gap | Build and decision IDs, affected occurrences, unsupported or incomplete evidence, owner and retest trigger |

Store a skipped occurrence separately from an absent counter, missing mapping
or interrupted observer. An occurrence with neither true nor false branch
count is a valid skip in this probe only when the source map contains the
branch and the function was independently observed exactly once. Native MC/DC
records and condition pairing need separate validation before they can support
product coverage. The pattern example currently has no condition mapping.

## S05 multi-peer error aggregation

Run `python3 tools/decision-coverage/s05_multi_error.py` for three isolated
evaluations of `record_multi_error`. Use `--replay` with the printed run
directory to recheck the binary, profiles, test verdicts and compiled branch
mapping. The [S05 observation](../../evidence/s05/multi-error-decision-candidate.json)
records candidate pairs for both conditions. This collector reports the
nightly compiler's **zero native MC/DC records** as a measured gap; it does
not award release MC/DC credit. Other resolver decisions still need coverage.

## S03 recursion pair rule

Run `python3 tools/decision-coverage/s03_recursion.py` to take one profile
and one independent socket observation per recursion case. Use `--replay`
with the printed run directory to regenerate the pair report in a new
directory from its binary, profiles and application observations.

For `unique-cause-compatible/recursion-v1`, both cases must change the
evaluated target condition and the refusal outcome in the same compiled guard.
The other operand normally must have the same evaluated value. The only
allowed completion is the skipped `!allowed` operand. The observer must
record the same kernel peer and the same permission result for both requests.
In this fixture the recursion callback bases its permission solely on kernel
peer IP, and `Dispatcher::dispatch` passes that Boolean by value to `route`.
Reading it at the guard has no side effects. Keep the skipped operand marked
as skipped in the compiled trace and use the independent observation solely
to establish that the input stayed fixed.

## S03 UDP glue retry decision

Run `python3 tools/decision-coverage/s03_udp.py` for the four isolated
S03-UDP-002 glue trials. Every trial begins with a response larger than the
negotiated 512-byte UDP budget. The observer tests the actual UDP result and
records the request type and additional count independently of LLVM.

The left condition is whether the prepared response has additional records.
The right condition is whether the first question has one of the service
types eligible for a retry without glue. Permit completion of the skipped
right condition only with the same single observed question type in both
trials. The prepared response carries the same immutable question as the
request. The left condition is always evaluated. Compare the fallback body's
counter with the two condition paths. Equal external truncation outcomes
are possible even when the internal retry decision differs.

## S04 forwarding suppression and precedence

Run `python3 tools/decision-coverage/s04_forwarding.py` for one instrumented
process per request and `--replay` to verify a retained run. The ordinary
MSRV test replays the full pinned fixture. The coverage runner verifies the
resolver handoff and counted authority probes before reading the matching
compiled condition paths.

The pair rule permits completion of skipped precedence operands from the
single-domain ASCII rule inputs. The compiled path still records the operand
as skipped. For suppression, a skipped authority lookup cannot establish
what the callback would have returned. See the [S04 scope and
gaps](../../evidence/s04/FORWARDING-DECISIONS.md).

## S04 IPv6 listener address and scope

Run `python3 tools/decision-coverage/s04_listener.py` for one profiled IPv6
listener comparison per pinned case. Use `--replay` with the printed run
directory to verify the binary, profiles, and selected groups. The address
pair holds both scope IDs fixed and records the skipped scope comparison as
skipped. The scope pair observes the address comparison evaluating true in
both executions. A changed port exits before either IPv6 comparison and
cannot supply an independence pair for those conditions.
[Scoped listener fixture](../../evidence/s04/ADVANCED-SELECT.md#scoped-ipv6-listener)

## S04 CNAME policy rewrite guard

Run `python3 tools/decision-coverage/s04_cname.py` for one decision evaluation
per case. Replay the printed run directory with `--replay` to verify the
attributed profile and observed application result. The application witness
retains the input wire digest and the reply observed before encoding. The
collector verifies which wire fields changed before accepting a pair. It
keeps skipped conditions visible and uses the immutable resolver input to
prove that a skipped non-target stayed fixed.
[CNAME rewrite fixture](../../evidence/s04/CNAME-POLICY.md#dispatcher-rewrite-guard)

## S04 TXT and EDNS reports

Run `python3 tools/decision-coverage/s04_report.py` to profile each pinned
wire report case in a separate process. Replay the printed run directory
with `--replay` to verify the formatter decision and packet observation.
The TXT pairs hold reporting availability or QTYPE fixed as appropriate.
LLVM maps the shared EDNS and report-presence tuple as a single branch.
The report records whether that branch ran and its outcome. Individual
tuple components receive no independence credit from this run.
[Report mode fixtures](../../evidence/s04/CORE-REPORT.md#reporting-enabled-and-disabled)
