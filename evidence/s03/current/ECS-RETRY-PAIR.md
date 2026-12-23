# Fixed ECS presence across a refusal decision pair

Shared slot `293.1` now has a candidate pair for the first condition of
`response.response_code() == Refused && upstream_ecs_request.is_some()`.
It retains S03 egress and S05 ECS ownership. The compiled occurrence and
both operand indices come from the pinned `b83dc4c1` daemon. The four retained
profiles, application outcomes and independent expectations are unchanged.
Independent review of the completion proof and pair remains pending.

| Passing case | Actual trace | Completed condition values | Decision | Recorded upstream work |
| --- | --- | --- | --- | --- |
| `S03-DEADLINE-TCP-READY` | `F-` | `FT` | False | `udp/ecs`, then `tcp/ecs` |
| `S03-DEADLINE-UDP-EXPIRED` | `TT` | `TT` | True | One `udp/ecs` |

The target refusal predicate and the decision change. The second operand is
evaluated true in the expired UDP case and skipped in the TCP control. Its
independent value is true in both cases:

* The [fixture](../../../tools/reference/s03_deadline_cases.py) specifies the
  same complete query with one OPT and a canonical IPv4 ECS option:
  `192.0.2.0/24`, source prefix 24, scope zero.
* The [controlled peer](../../../tools/decision-coverage/s03_deadlines.py#L25)
  compares the complete received bytes with that fixture before recording
  each `/ecs` request. TCP fallback preserves ECS. Both trials' complete
  client results and peer request lists must match the independent expectations.
* The resolver's [source](../../../crates/tdns-resolver/src/lib.rs#L1560)
  derives an immutable `upstream_ecs_request` from the encoded query at the
  start of the outer exchange loop. No assignment changes that local before
  the guard. `is_some()` is a pure presence read. Both first upstream queries
  therefore establish `Some` independently of the skipped branch counter.

Each endpoint has one outer resolver-function entry and exactly one refusal
guard evaluation in each trial. The TCP control performs two wire exchanges
inside the transport fallback and returns NOERROR before this single outer
guard. The delayed UDP exchange returns REFUSED; its next attempt exceeds the
deadline before another response reaches the guard. The exact observed triples
are `[0,1,1]` / `[0,0,1]` for the TCP operand pair and `[1,0,1]` / `[1,0,1]`
for the UDP pair. There is no selection from mixed guard evaluations.

The [shared-pair verifier](../../../tools/reference/s03_shared_pairs.py)
binds both operands to the actual compiled decision, validates the canonical
ECS fixture and capture inputs, and checks both application trials before
crediting the completion. The source crosswalk reconstructs the complete
two-condition AND expression. Five focused controls reject loss or alteration
of ECS, changed peer work in either case/trial, changed client replies or
capture inputs, and a missing trial. Existing compound controls reject changed
non-targets, fabricated skips, multiple entries and reassigned compiled copies.

The [shared ledger](README.md#shared-slot-measurements-and-isolated-pairs)
includes this retry pair, the later [caller attribution](CORRELATION-CALLER.md)
and the [ECS absence pair](ECS-OPTIONS.md) under their respective owners.
The primary ledger retains 265 candidates / 125 open; the separate S03 transport
supplement retains 66 / 28. Slot `294.1` still lacks a false presence outcome;
this completion supplies no pair or exemption for that separate occurrence.
The release critical denominator and independent acceptance remain open.

On `d6709df12bb62467aaf2429a6eec654876eabedd` plus this increment, all 782
offline evidence tests and 51 focused pair/source controls passed. The primary
ledger and all 1,132 retained application profiles remained unchanged. No
production Rust source or root build input changed.

```sh
PYTHONPATH=tools/reference python3 -B -m unittest \
  test_s03_ecs_retry_pair test_s03_shared_pairs test_s03_source_crosswalk
python3 -B tools/reference/verify_current_transport.py
```
