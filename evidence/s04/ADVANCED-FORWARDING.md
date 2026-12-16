# S04 Advanced Forwarding route selection

The pinned Advanced Forwarding app initialized each synthetic snapshot and
processed the queries in two isolated .NET processes, 401592 and 401604.
Both produced the same 50 decisions. The runner verified four loaded
assemblies by SHA-256. An earlier exploratory run rejected the common
assembly rebuilt beside the app. The capture uses the reviewed common
assembly from the pinned server build.
[Locked inputs](forwarding-inputs.json) · [Paired reference](forwarding-reference.json)

| Variation | Observed selection |
| --- | --- |
| Apex, exact name, sibling and descendant | The apex reaches the catch-all. An exact route applies to its name and descendants. The wildcard applies to the sibling. |
| Reversed distinct rules | All routes and selected client prefixes match the original order. |
| Duplicate exact and wildcard rules | The first equal exact rule and the last equal wildcard win. |
| Group and route changes | The longer client prefix overrides the broad group. Changing a target under the same exact rule changes the exact and descendant routes only. |
| Locally served name | Only the catch-all consults the app's local-zone observer. A positive result suppresses the catch-all. The native dispatcher gives a complete local answer precedence over forwarding. |
| No group, RD clear or empty targets | The app produces no forwarding intent. An empty target list on the winning rule falls through without selecting its broader competitor. |

The forwarding comparator rejected reused process provenance and a
suppressed route change with the same matched rule. The first Rust replay
rejected an empty target list during construction. The corrected replay
accepts it and passes all 50 observations. The resolver boundary receives
the selected rule, client prefix, ordered targets, transport and DNSSEC
setting. The client prefix remains internal and the reply carries no ECS
added by the forwarding policy. Addresses are carried as endpoint strings
for the resolver to validate and interpret.

The Q024 test also runs a separate corpus through the dispatcher and a
controlled UDP resolver. Two loopback peers return the same answer bytes.
An independent observer records their receiving socket. Under an unchanged
snapshot all three executed queries agree. Replacing one route changes the
peer for the affected group while its answer bytes agree. The unaffected
group stays on the original peer. Changing a local record in a separate
snapshot changes only its answer. The local answer and the denied recursion
case each have a bounded peer observation window. A fourth corpus entry has
missing client context and stays unknown. Replacing the observed changed
peer with the original peer causes the impact control to fail.

This is S04 policy preparation for S05-FORWARD-001 and the route portion of
Q024. The [combined replay](CONFIGURATION-IMPACT.md) also exercises a list
exception, a local answer edit, and unknown context.
Production resolver wiring, native-authority integration, daemon activation
of imported files, and the full Q033 transport, DNSSEC and warm-cache checks
remain open. The file import and reload replay has its own record.
[AdGuard Upstream import and reload](ADGUARD-UPSTREAM.md)

## One-character exact rule and catch-all order

The original app compared the length of the matched pattern, including the
one-character catch-all. The eight `S05-FORWARD-001` observations here cover
both declaration orders in processes 448282 and 448309. They match the
exploratory observations from 447245 and 447270. The comparator rejected a
suppressed order effect and reuse of a process.
[Inputs](forwarding-single-label-inputs.json) · [Paired reference](forwarding-single-label-reference.json)

| Query and order | Original | Rust selector on `dev` |
| --- | --- | --- |
| `a` or `child.a`, catch-all first | Catch-all UDP target and one local-zone probe | Exact TLS target with zero probes |
| `a` or `child.a`, exact first | Exact TLS target with zero probes | Same |
| Locally served `a`, catch-all first | One probe suppresses the catch-all and the app falls through | Exact TLS target with zero probes |
| Locally served `a`, exact first | Exact TLS target with zero probes | Same |
| Unmatched `b`, either order | Catch-all UDP target and one local-zone probe | Same |

Commit `333510c` gives the more specific rule priority in either order. The
Rust dispatcher regression observes that route and its TLS intent for the
apex and descendant, including the zero local-zone probes. The three
order-sensitive original rows stay explicit in the replay. This
compatibility difference awaits review. Recheck
both orders with a complete and incomplete native authority response at S06,
when the intended deployment has a resolver to exercise the selected routes.

```sh
tools/reference/capture_forwarding.sh
tools/reference/capture_forwarding.sh --single-label-order
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdns-engine --test forwarding --locked --offline
cargo +1.99.1 test -p tdns-policy --test forwarding_tiebreak --locked --offline
```
