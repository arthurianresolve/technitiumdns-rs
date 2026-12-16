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
| Duplicate exact and wildcard suffix rules | The first equal exact rule and the last equal wildcard suffix win. |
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

| Query and order | Original and offline Rust replay |
| --- | --- |
| `a` or `child.a`, catch-all first | Catch-all UDP target and one local-zone probe |
| `a` or `child.a`, exact first | Exact TLS target with zero probes |
| Locally served `a`, catch-all first | One probe suppresses the catch-all and the app falls through |
| Locally served `a`, exact first | Exact TLS target with zero probes |
| Unmatched `b`, either order | Catch-all UDP target and one local-zone probe |

Commit `333510c` gave the exact rule priority in either order. Against the
pinned observations, the prior Rust selector returned the exact TLS target
for the catch-all-first apex. The replay now follows the recorded order
for both explicit rules and AdGuard files. Recheck both orders with complete
and incomplete native authority at S06, when the resolver can exercise the
selected routes.

## Additional rule edges

The first capture produced 23 identical decisions across processes 494451 and
494465. Processes 494875 and 494889 reproduced the comparison byte for
byte. The extended capture in 518157 and 518171 agreed on 28 decisions and
preserved the first 23 observations. The rerun in 520972 and 520987
reproduced the extended comparison. The comparator rejected a replaced
target on the first of two bare catch-alls and rejected reused process
provenance.
[Inputs](forwarding-rule-edges-inputs.json) · [Paired reference](forwarding-rule-edges-reference.json)

| Variation | Observed selection |
| --- | --- |
| Duplicate bare catch-alls | The first declaration retains its target in both UDP-first and TLS-first order. |
| AdGuard `[/*/]` and `[/a/]` | Equal-length matches follow file order. Catch-all first probes for the local zone and honors a positive result. Exact first selects the explicit target without a probe. |
| Malformed name and raw Unicode beside a valid name | The valid neighbor routes. The raw Unicode entry misses the equivalent DNS A-label. If all explicit entries are inert, the file default is eligible. |
| Configured case | Uppercase rule spelling misses the ASCII-folded question. The lowercase control routes. |
| Root | The empty-string rule selects the root with zero local-zone probes. A bare catch-all takes precedence when both rules match it. |
| Empty target list on the catch-all | The app falls through with zero local-zone probes. The file default is suppressed. |
| Trailing dot in a configured rule | The dotted rule misses the parsed DNS question. The same rule spelled without the dot selects the exact route. |
| Label length and punctuation | A 64-octet label can coexist in the original configuration with a matching 63-octet label. The query contains the 63-octet label. Underscore and slash rule labels also select their configured route. |

The first native rule-edge replay rejected the mixed legacy rule before
dispatch. The legacy import now preserves supported names and reports
skipped positions for migration diagnostics. Native rule construction
still validates the entire domain list. The importer reports the dotted and
64-octet entries as skipped in the new cases. The original source accepts
their spelling at configuration time. The first replay of the slash case
failed in Hickory's ASCII presentation parser before dispatch. The fixture
now constructs DNS labels directly and the dispatcher reproduces all 28
decisions. Daemon configuration still needs to call the importer.

## Multiple patterns per forwarding entry

For `S05-FORWARD-001`, processes 665039 and 665052 agreed on all 24 decisions.
Processes 665625 and 665638 reproduced the comparison file byte for byte.
The comparator rejected a wildcard substituted at its own apex and reused
process evidence. [Inputs](forwarding-multi-pattern-inputs.json) · [Paired reference](forwarding-multi-pattern-reference.json)

The captures vary exact, wildcard and catch-all patterns within entries as
well as the order of competing entries. At `lab.example.com` the first equal
exact pattern wins even when the entries contain other patterns. The wildcard
`*.x.lab.example.com` matches the descendant and excludes its own apex. An
equal-length exact `a.x.lab.example.com` wins in either tested declaration
order. Only the unrelated catch-all queries probe local authority. A positive
probe suppresses that route.

The Rust offline replay checks the selected rule, target endpoint, transport,
DNSSEC intent and local-zone probe count through config import and dispatch.
It uses controlled authority and resolver observers. The selected upstream
transport and DNSSEC checks still require S05 and S06 integration evidence.

```sh
bash tools/reference/capture_forwarding.sh --multi-pattern
cargo +1.99.1 test -p tdns-engine --test forwarding --locked --offline q033_multi_pattern_entries_match_original_precedence
```

## Configuration startup

The pinned app agreed on four observations across processes 517718 and
517731. Processes 520854 and 520867 reproduced the same comparison. The
runner starts a fresh app for each configuration and confines typed error
capture to the two named negative snapshots.
[Inputs](forwarding-config-startup-inputs.json) · [Paired reference](forwarding-config-startup-reference.json)

| Forwarder configuration | Observed outcome |
| --- | --- |
| Unknown forwarder name | Initialization raises `System.FormatException`. |
| Omitted `forwarders` property | Initialization raises `System.Collections.Generic.KeyNotFoundException`. |
| Explicit empty `forwarders` list | Initialization succeeds. The exact rule falls through with zero local-zone probes. An unrelated name selects the configured catch-all and probes once. |

The comparator rejected a substituted exception category and repeated
process provenance. The two failed initializations have no query
observations. The offline import reports `UnknownForwarder` and
`MissingRuleField` for the two rejected configurations. The successful
snapshot reaches the dispatcher, with the exact rule falling through and
the catch-all selecting the configured target and probing once.

## Legacy domain JSON shapes

Processes 586241 and 586254 agreed on 30 observations using the pinned app.
Processes 586731 and 586746 reproduced the comparison byte for byte. The
suite records two startup errors, 25 fallthroughs and three routed queries.
All 28 queries observed zero local-zone probes. The comparator rejected a
removed root match for `[null]` and reuse of a process.
[Inputs](forwarding-config-domains-inputs.json) · [Paired reference](forwarding-config-domains-reference.json)

| `domains` value | Observed outcome |
| --- | --- |
| Missing property | `System.Collections.Generic.KeyNotFoundException` during initialization |
| Scalar string | `System.InvalidOperationException` during initialization |
| `null` or `[]` | Initialization succeeds and all four queries fall through |
| `[null]` | The root selects the empty-string rule |
| `[17]` | The question `17` selects the rule `17` |
| `[true]` | The question `true` falls through |
| `["EXAMPLE.test"]` | The question `example.test` falls through |
| `["EXAMPLE.test", "example.test", "example.test"]` | The question `example.test` selects the lowercase rule once |

The legacy reader converts each array member through `JsonElement.ToString()`
before set insertion. The app folds the query to lowercase and compares it
against those stored strings. Rust import and dispatcher replay agree on all
30 observations. Missing and scalar values map to `MissingRuleField` and
`InvalidRuleField`. A separate Rust test preserves numeric token spelling,
including `1e1`, `1.50` and `-0`.
[Pinned set reader](https://github.com/TechnitiumSoftware/TechnitiumLibrary/blob/e977ca5c56e0eda080b17fcd6eb4291c108be7db/TechnitiumLibrary/JsonExtensions.cs#L52-L70) · [Pinned forwarding constructor](https://github.com/TechnitiumSoftware/DnsServer/blob/9c16176002f17d88a255180d2668169411dc39e7/Apps/AdvancedForwardingApp/App.cs#L374-L389)

## Rust configuration import

All eight forwarding corpora enter through `tdns-config` and the policy
compiler. The 241 observations reproduce the pinned startup categories and
route decisions, with the three reviewed AdGuard loop exclusions recorded
separately. The replay still uses controlled authority and resolver
observers. The configuration retains ordered rules, forwarder references,
file references and target DNSSEC settings. It normalizes client prefixes,
rejects duplicates and keeps dangling longest prefixes inert. Rust tests
also cover disabled groups, a global disable and input and target expansion
bounds.
[AdGuard loop exclusions](ADGUARD-UPSTREAM.md#endpoint-scheme-matrix) · [Forwarding decision cases](FORWARDING-DECISIONS.md)

The importer accepts strict JSON and limits each document to 128 KiB and
the estimated expansion of named targets to 4 MiB. Referenced proxies and
unsupported protocols produce explicit errors. Commented app JSON, live
file management, daemon activation and resolver transport remain open.

```sh
tools/reference/capture_forwarding.sh
tools/reference/capture_forwarding.sh --single-label-order
tools/reference/capture_forwarding.sh --rule-edges
tools/reference/capture_forwarding.sh --config-startup
tools/reference/capture_forwarding.sh --config-domains
tools/reference/capture_forwarding.sh --route-decisions
python3 tools/reference/verify_evidence.py
cargo +1.99.1 test -p tdns-config --test forwarding --locked --offline
cargo +1.99.1 test -p tdns-engine --test forwarding --locked --offline
cargo +1.99.1 test -p tdns-policy --test forwarding_tiebreak --locked --offline
```
