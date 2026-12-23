# Identifying one response-correlation call among mixed helper entries

Shared slot `368.0` has a candidate pair for question-list equality in
`Datagram::is_answer_to`. It retains S03 egress and S05 validation ownership.
The pair uses the same pinned `b83dc4c1` executable and four existing profiles;
application expectations, recorded outcomes and raw counters are unchanged.
Independent review of the attribution and pair remains pending.

The wrong-question TLS case calls the helper four times. Its last predicate
has two true and two false observations, so aggregate counts alone cannot
identify a particular invocation. The connection comes from the caller:
primary slot `15.1` directly observes the return of exactly one helper call
inside `PeerForwarder::tls_exchange`.

| Passing case, in both trials | Caller `15.1`: true, false, entries | Each of helper's first four predicates | Helper `368.0`: true, false, entries | Trace of the selected call |
| --- | --- | --- | --- | --- |
| `S03-UPSTREAM-TLS-DEFAULT` | `[1,0,1]` | `[10,0,10]` | `[10,0,10]` | `TTTTT` |
| `S03-UPSTREAM-TLS-WRONG` | `[0,1,1]` | `[4,0,4]` | `[2,2,4]` | `TTTTF` |

## Attribution argument

1. The exact [helper body](../../../crates/tdns-wire/src/datagram.rs#L397)
   returns its complete five-condition AND. It is synchronous and each
   predicate occurs at most once per function entry. Source bounds reject
   repetitions, closures, opaque expansions and changed ownership. The source
   formula retains the negated first predicate and each distinct occurrence.
2. The raw function-entry total is N. Each of the first four predicates has
   N true evaluations and zero false evaluations. With the source bound, this
   proves each of those predicates is true in every helper entry. The final
   predicate has exactly N evaluations in total.
3. The exact [caller expression](../../../crates/tdns-resolver/src/lib.rs#L1859)
   is `result.0.is_answer_to(query)`. Its own compiled occurrence, function
   entry and true/false counters identify one direct call and its returned
   value. The selected call is the sole one at this source location in the
   sole `tls_exchange` body entry; no order among other helper calls is needed.
4. All four non-target predicates are therefore true in that particular call.
   The helper returns only their AND with the last predicate, so its observed
   return identifies the last predicate as true versus false. Both endpoints
   evaluate all five conditions. The target and decision change while every
   non-target remains true; no skipped operand needs a completion.

The [controlled peer](../../../tools/decision-coverage/s03_upstreams.py#L57)
prescribes a matching question or changes its first label from `a` to `x`.
Both cases independently pass their expected client replies, source address,
ALPN, connection and request counts in both trials. The existing ordinary
MSRV replay checks their functional behavior separately.

The [binder](../../../tools/reference/s03_correlation_pair.py) rederives the
complete source formula and exact helper/caller bodies, then reconciles both
counter views under each profile digest. The candidate-source verifier also
requires the exact caller bound. This proof applies only to these declared
source regions and cases. A mixed non-target, missing target count, additional
caller evaluation, changed helper return expression or changed compiled copy
reopens the pair. Caller and callee guards remain separate compiled conditions;
the existing primary caller candidate is not copied into a second callee slot.

Eleven focused controls exercise those premises, input and application-result
changes, profile reuse, missing trials, Boolean numeric substitutions, opaque
execution contexts and mutation or removal of the credited caller bound.

At `862d23a3` the shared ledger had 100 candidates and 672 open slots.
Of the eight open slots with both outcomes, only `334.0` affected S03.
The later [ECS option trials](ECS-OPTIONS.md) exposed a second such S03
slot, `373.0`. See the [shared ledger](README.md#shared-slot-measurements-and-isolated-pairs)
for the combined results. The primary ledger retains 265 / 125 and the
S03 transport supplement 66 / 28. Missing counters, unsupported patterns,
source-only decisions and the release critical denominator retain their open
obligations. No exclusion or independent acceptance is added.

On `3591e85ae4cf0196eb8de69906c75cd78bd52b97` plus this increment, all 793
offline evidence tests and 57 focused pair/source controls passed. Exact
source-crosswalk replay reproduced the report. The primary ledger and all
1,132 application profiles remained unchanged; no production Rust source or
root build input changed.

After integrating the newer S05 shared ECS evidence, the combined tree at
`beadc2df68c5d00f8cb91ff3deb9a38c9d41a878` passed all 801 offline evidence
tests. The incoming changes added no production Rust source changes and
preserved the S03 primary and shared observations.

```sh
PYTHONPATH=tools/reference python3 -B -m unittest \
  test_s03_correlation_pair test_s03_shared_pairs test_s03_source_crosswalk
python3 -B tools/decision-coverage/s03_source_crosswalk.py \
  evidence/s03/current/source-crosswalk.json --replay
python3 -B tools/reference/verify_current_transport.py
```
