# S03 decision observations

The optional probe measured the compiled `Dispatcher::route` guard on the
source and tests in `d9d20cc5c5a9a734053afe33a28c72cfb21317c1`. Its
[observation manifest](recursion-decisions.json) records the source, compiler,
binary, tool, lockfile, individual profile and coverage-export digests. The
ordinary Rust 1.99.1 run and the separate nightly build passed the same four
application assertions. The nightly uses `condition` instrumentation with LLVM
23.1.5. No opt-in tool enters the MSRV build.

The ordered conditions are `!query.recursion_desired()`, then `!allowed`. Each
case ran in a separate process with one correlated UDP question and one
evaluation of the same compiled guard. The refusal body's counter identified
the decision outcome. A zero counter denotes a skipped second operand only
when the first operand evaluated true in that attributed guard and the
compiler map contains both occurrences.

| Case | RD absent | Permission denied | Refusal body executed |
| --- | --- | --- | --- |
| S03-RECURSE-001 | F | F | No |
| S03-RECURSE-002 | T | Skipped | Yes |
| S03-RECURSE-003 | F | T | Yes |
| S03-RECURSE-004 | T | Skipped | Yes |

Cases 001 and 003 isolate permission with RD held true. Cases 001 and 002
change RD with the observed precomputed permission held true, while the
compiled second occurrence is skipped in 002. Keep the RD pair open pending
validation of the completion rule. Cases 001 and 004 change both request
inputs and are ineligible under unique cause. The compiler emitted no native
MC/DC records. The branch observations are eligible for review, with no
accepted MC/DC total.

| Area | Changed production decisions and evidence status |
| --- | --- |
| S03-RECURSE | The recursion guard has per-occurrence observations. The standard query and class guards, control hook exits and ordinary UDP ANY handling have functional checks. Other dispatcher occurrences need structural attribution. |
| S03-UDP | UDP admission and length bounds, response budget, optional EDNS, glue removal, minimal TC and answer encoding have socket observations. Structural attribution and the paired original UDP boundary run are open. |
| S03-EGRESS | Family selection, optional source bind, scope validation, socket deadlines and encrypted negotiation are implemented. Q031 has paired outcome evidence. Source-selection and connection-reuse decisions require structural attribution through the S05 integration. |
| Stream and PROXY | Length framing, timeout, immediate-peer trust, version, family, transport, header bounds and TLV framing have socket tests. Relevant condition paths are unmeasured. |
| Encrypted listeners | TLS and ALPN admission, DoH method and body validation, QUIC stream admission and DoQ framing have socket tests. Relevant condition paths are unmeasured. |

Run `python3 tools/decision-coverage/s03_recursion.py` with the installed
`nightly-2026-11-09` and matching LLVM tools. The script creates an ignored
scratch directory for the build and separate raw profiles. The initial manual
instrumentation command left build-script profiles in the checkout root. Those
profiles were retained under the ignored run directory. The reproducible
script puts build-script profiles in its scratch directory immediately. S03
remains open.
