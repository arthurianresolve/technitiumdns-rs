# Native routing and referral integration snapshot

**Freshness:** this report retains its recorded runtime. The later
[client-admission update](../../s03/CLIENT-FAIRNESS.md) at `f621db4c` requires a new
current-source replay. Default freshness checks remain enabled.

Producer: **`5ab366b5`**. Stock daemon: **`6948d1ba`**, matching the runtime
through `4402e2e5`. This is a source-bound snapshot. Later client-admission
changes require a new current-source replay; archive verification grants no
freshness or acceptance credit.

[Report](report.json) · [Capture, verifier and raw audit](../../../tools/reference/native_integration_evidence.py) ·
[Verifier tests](../../../tools/reference/test_native_integration_evidence.py)

The unchanged [routing](../native-routes-reference.json) and
[referral](../referral-reference.json) baselines come from two pinned original
processes per fixture. Both original comparators passed unchanged-driver
controls on this stock daemon before recording was added. The controls retain
225 client exchanges; the recorded matrix repeats both suites twice in four
isolated loopback-only namespaces, starting **38 fresh daemons**.

| Matrix | Recorded result |
| --- | --- |
| Native route/authority precedence | Two sets of 161 client packets, including the fallback control and 80 cold/warm pairs. Full reply-body digests, selected peers, two declaration orders, five zone states, two client groups and three single-edit impact counts match the original. |
| Unbound and bound child referrals | Two sets of 64 replies. Each run has 50 original matches, twelve stricter forwarding refusals and two unbound child referrals. With the explicit child binding, both child queries match the original answer and warm behavior. |

Across 450 client observations, 322 routing replies and 100 referral replies
match their original comparisons. The 24 stricter refusals and four unbound
referrals are deliberate differences, tracked separately in the
[deviation register](../../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
as `S06-FWD-RECURSION-PERMISSION` and `S06-EXPLICIT-DELEGATION-BINDING`.
Both remain pending independent compatibility review. Native upstream DO=1
remains the separate existing `S05-UPSTREAM-DO` policy difference.

Private traces retain all client/peer packets, physical peer endpoints,
successful UDP sends, child-listener positive controls, daemon identities,
configuration inputs and measured quiet windows. The stock executable and
compiler artifacts match the committed build parent. The report contains
packet-free normalized fields and hashes; raw captures stay private.

Seventeen Python verifier tests cover wrong-peer attribution despite equal
answers, wire/impact changes, bound/unbound confusion, hidden differences,
Boolean/integer substitutions, missing probes, incomplete profiles and source
substitution. The existing Rust regressions
`q033_native_zone_precedes_advanced_rules_in_both_orders_and_views` and
`child_completion_obeys_view_permission_and_current_glue` each passed in an
isolated namespace with locked offline Rust 1.99.1 and the fixture-roots feature
on this recorded runtime. No structural-coverage credit is inferred.

An earlier recorder attempt failed after collecting the routing profile because
socket tuples had not yet been converted to JSON lists. That failure log is
retained; its full raw observations were not saved, so that attempt receives
no replay credit. The corrected recorder emits JSON endpoint lists and retains
partial observations before validation. A controlled driver interruption also
retains its partial record and is rejected as incomplete. Only the complete audited repeats
enter this report.

```sh
python3 -B tools/reference/native_integration_evidence.py --verify-archive
python3 -B tools/reference/native_integration_evidence.py --audit-archive LOCAL_CAPTURE_DIRECTORY
python3 -B -m unittest discover -s tools/reference -p test_native_integration_evidence.py
```

The default verifier still requires current runtime identity. This native
`--resolver-config` matrix does not qualify the legacy forwarding index against
the prior linear scan, encrypted lifecycle limits, other S05/S06 comparisons,
representative load, independent disposition or integrated acceptance. The
older integrated-forwarder source guard remains unchanged.

After reconciliation with `6c48161d`, the 17 recorded-scope verifier tests,
three deviation-ledger tests and archived raw audit passed. All six default
source-bound campaign verifiers rejected the newer runtime mismatch. The API
plan passed against pinned server source, and the 92-entry register remains
structurally consistent with the 80-row S05 adjudication queue. The full
verifier now stops at the stale waiter-retry snapshot; the older integrated
source guard also remains unchanged.
