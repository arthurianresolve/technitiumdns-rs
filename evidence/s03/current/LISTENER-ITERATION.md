# Attributing the configured DoQ listener iteration

Shared slot `515.0` now has a candidate pair for the Option-presence guard in
`Config::bind`. It belongs to S03 early admission and TLS policy. The
[shared ledger](shared-pairs.json) binds it to the same compiled occurrence,
branch index and four retained profiles from the pinned `b83dc4c1` daemon.
No application run, production source, expected result or profile was replaced.
Independent review of the attribution and Option observer remains pending.

The [source](../../../crates/tdnsd/src/dns.rs#L155) visits a fixed array:
DoH3 first, DoQ second. It tests `if let Some(addr) = addr` once per element.
The loop has no await, nested repetition, callback or unresolved expansion;
its true branch synchronously binds one QUIC listener. The enclosing function
is async. This proof applies only to the exact reviewed loop and does not
extend the synchronous helper rule to arbitrary async bodies.

| Passing case | Independently configured endpoints | Guard counts: true, false, body entries | Selected second iteration |
| --- | --- | --- | --- |
| `S03-MATRIX-DOT-GOOD` | DoT present; DoH3 and DoQ absent | `[0,2,1]` in both trials | DoQ absent, false |
| `S03-MATRIX-DOQ-GOOD` | DoQ present; DoH3 absent | `[1,1,1]` in both trials | DoQ present, true |

The [capture argument builder](../../../tools/decision-coverage/s03_matrix.py)
selects exactly one listener flag from each case prefix. Both cases omit DoH3,
so the first iteration's predicate is independently fixed false. Two actual
guard evaluations and one body entry then identify the second iteration's
opposite verdicts. This is a single-condition decision; no non-target operand
is invented. The successful expected startup and application outcomes are
checked independently in both trials, with ordinary MSRV controls retained by
the existing transport verifier. The existing [Option observer](INVOCATION-ATTRIBUTION.md#compiler-observer-controls)
demonstrates polarity for the single `Some(identifier)` pattern; it does not
qualify slice, tuple or guarded patterns.

The [binder](../../../tools/reference/s03_listener_pairs.py) checks the exact
source-body, loop and pattern digests, source ownership, loop kind, compiled
owner, source crosswalk, both passing application cases, four distinct profile
digests, one body entry and the complete two-iteration count. A separate
candidate-source check rederives that bound. The source formula, repeated-call
and while-let methods retain their original limits.

Nine focused controls reject incomplete or extra loop evaluations, mixed or
Boolean count substitutions, additional body entries, changed outcomes or
capture inputs, reused profiles, a missing trial, missing/nested/wrong loops,
altered regions, changed body ownership, opaque execution contexts, reassigned
compiled owners and changes to the bound in the credited ledger.

The shared ledger now contains 100 candidates and 672 open slots after the separate
[ECS retry pair](ECS-RETRY-PAIR.md) and [caller attribution](CORRELATION-CALLER.md),
including other slice owners. Eight slots have
both outcomes without a demonstrated pair.
The primary ledger retains 265 candidates / 125 open; the separate S03 transport
supplement retains 66 / 28. No missing counter, exclusion, source-only decision
or critical-denominator obligation is closed by this pair.

On `85b7b6f3fde0d41eb47f2cda696ab1455c98ee28` plus this increment, all 777
offline evidence tests and 216 focused S03 controls passed. Exact source
crosswalk replay reproduced the report; the primary ledger remained unchanged.
No production Rust source or root build input changed.

```sh
PYTHONPATH=tools/reference python3 -B -m unittest test_s03_listener_pairs
python3 -B tools/decision-coverage/s03_source_crosswalk.py \
  evidence/s03/current/source-crosswalk.json --replay
python3 -B tools/reference/verify_current_transport.py
```
