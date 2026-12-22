# S03 critical release mapping and source review

The [source-range map](release-scope-candidates-a7dd593.json) selects 188
scope memberships at 185 distinct Rust line and column locations in the
pinned, default-feature Linux `tdnsd` release binary. The
[occurrence report](release-occurrences-8c8778e.json) maps those coordinates
to compiled symbols and replays 12 raw daemon profiles from the
[UDP destination](udp-destination-daemon-pairs-804d233.json) and
[recursion](daemon-recursion-pair-e3ab05b.json) cases. Reproduce the report with:

```sh
python3 tools/decision-coverage/s03_release_occurrences.py \
  --udp-run .reference/s03-daemon-udp.h4wetgex \
  --recursion-run .reference/s03-daemon-recursion.ho6aycs7 \
  --output evidence/s03/release-occurrences-8c8778e.json --replay
```

The 185 coordinates contain 449 branch records in LLVM's file map and 355
records in its function map. At 94 coordinates the cardinalities differ;
these need occurrence attribution before a complete denominator. A different
cardinality does not by itself prove a missing or infeasible Rust condition.
Nine compiled occurrences have complementary singleton counts among these
profiles. The [recursion](RECURSION.md) C1/C2,
[startup and dispatch](recursion-start-pairs-d43ed0b.json) and
[UDP destination](UDP-DEST-SITE-INVENTORY.md) D03 records now attribute all
nine as eligible daemon-release singleton pairs pending independent review.
The [D01 call-site replay](udp-d01-callsite-pair-d43ed0b.json) attributes a
tenth pair with two evaluations per daemon process. The
[egress source daemon cases](egress-source-daemon-pairs-72b75e2.json) add nine
one-evaluation validation pairs; [resolver availability
cases](recursion-availability-pairs-bee5a1e.json) add two more, for 21
eligible daemon release pairs in those records. The
[client loopback pair](recursion-loopback-daemon-pair-ed0664f.json) adds one,
the [UDP ANY query review](UDP-ANY-PAIR-REVIEW.md) adds two, and the
[DoT daemon review](DOT-DAEMON-PAIR-REVIEW.md) adds two, for 26 eligible
daemon release pairs in all.
These records check application results, non-target values, skipped operands
and exact invocation.
Other mapped and source-only decisions remain open.

The following complementary-count column describes the first 12 UDP and
recursion profiles only; the 22 egress validation profiles are in their own
record and are not included in that column.

| Scope | Candidate coordinates | File/function count differences | Complementary singletons in first 12 profiles | Open work |
| --- | ---: | ---: | ---: | --- |
| `S03-RECURSE` | 15 | 9 | 8 | Eleven daemon occurrences have eligible pairs across the first 12 profiles, availability supplement and loopback pair; review referral, `LookupResult` arms and `?` exits. |
| `S03-UDP` | 25 | 12 | 0 | Two daemon pairs now isolate the ANY query-type operand and route guard; UDP encoding, EDNS, ingress and cancellation decisions remain open. |
| `S03-UDP-DEST` | 13 | 10 | 1 | D01 and D03 have attributed daemon pairs; attribute repeated `receive` calls and isolate D04 and D06–D10 and source-only socket paths. |
| `S03-EGRESS` | 59 | 17 | 0 | Nine source-validation pairs are attributed in the daemon; IPv6 flow information remains harness-only. Isolate source rotation, actual binding, pool reuse, deadlines and cancellation. |
| `S03-EARLY` | 54 | 46 | 0 | One DoT handshake pair is attributed in the daemon; review early dispatch, stream admission, limits, framing and cancellation. |
| `S03-TLS-POLICY` | 22 | 1 | 0 | One DoT version-policy pair is attributed in the daemon; review DoQ, route selection, trust and native TLS setup. |

Three coordinates belong to two scopes: `ingress.rs:179:35` is shared by
`S03-UDP` and `S03-UDP-DEST`, and both `tls.rs:77` operands are shared by
`S03-EARLY` and `S03-TLS-POLICY`. Count each compiled occurrence once in a
reconciled denominator. The [source-only review](SOURCE-ONLY-OBLIGATIONS.md)
records known unmapped UDP and TLS constructs, but it does not yet classify
all source decisions. The selected source ranges and shared helper call paths
still need bidirectional review. Source text and nearest-function labels in
the candidate map are location aids, not proof of a compiled occurrence.

The [critical status](critical-coverage-status.json) therefore keeps the
release denominator and coverage percentage **unmeasured** across all six
scopes. Review of a gap does not earn coverage credit.
