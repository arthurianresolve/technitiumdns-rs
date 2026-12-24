# S03 operational follow-up

Checkpoint baseline: remote `dev` at
`890a1df8b1eb555afc845c7cd1cc10484c151fbf`, checked on 24 December 2026.
The six recommendations already have implementations or explicit evaluation
dispositions. The [execution plan](OPERATIONAL-IMPROVEMENTS.md) and its linked
records remain the source of each result's scope.

| Priority | Current disposition | Remaining material proof |
| --- | --- | --- |
| P0 transport counters | Implemented, including bounded operator snapshots and fault/recovery regressions | Current compiled decision pairs and independent review |
| P0 wildcard UDP | Two-interface IPv4/IPv6 replay passes, including identical link-local addresses, reordered replies, policy isolation and exact counter deltas | Original two-interface comparison, Q045 independent review and structural evidence |
| P1 connection lifecycle | Explicit DoT/DoH/DoQ and opt-in native DoT/DoH settings implemented, including capacity retained through QUIC draining | Independent configuration/compatibility review and current condition pairs |
| P1 client fairness | Shared connection, request and resolver-waiter ownership implemented across encrypted listeners | Current condition pairs and independent review |
| P1 TLS first flight | Evaluated; adoption awaits suitable released upstream server-selection support | Preserve P-384 and hybrid controls; qualify upstream support before changing policy |
| P2 UDP batching | [Fixed receive batching and payload reuse](udp-adaptive-evaluation/README.md) exceeded 5% throughput in four further schedules, meeting the full rule in two | Production integration remains deferred; a later proposal requires daemon workloads |

The unchanged production runtime matches the source snapshot used by the
`1773846f` inventory and the client-admission multi-interface campaign. No
historical pair receives credit for new lifecycle or admission decisions.

At this checkpoint, the inventory verifier and its 15 rejection controls,
24 linked-reader/multi-interface unit tests, the batching report verifier
and its 14 mutations, and seven batching observer controls passed. These
checks ran from this checkout; earlier Rust workspace results retain their
recorded revisions in [the validation record](VALIDATION-2026-12-24.md).

The default evidence verifier passed the fresh inventory, all three
multi-interface records and six refreshed waiter/view/cache/routing campaigns,
then rejected the integrated-forwarder runtime guard pinned to `68700e9a`.
That is an outstanding evidence refresh, not a passing complete evidence suite.
The guard must remain enabled.

The [admission-option follow-up](client-admission-cli/README.md) now publishes
four source-matched CLI candidates, 26 rejection controls, six verifier unit
tests and ten byte-matching raw profile/export reconstructions. The retained
capture was audited rather than duplicated. Its ordinary and instrumented
processes agree on all five prescribed application outcomes in both repetitions.
The default evidence gate checks this report before retaining its existing
integrated-forwarder freshness rejection.

The [run record](client-admission-cli/validation.json) retains source identity,
compiler, lockfile, commands, results and log digests. Rust regression checks
used the existing cached build checkout at `35871e03`; its complete runtime
and Rust test sources matched this checkpoint exactly. On Rust 1.99.1,
65 ordinary cases passed across transport/configuration unit tests, socket
counters/fairness/pools and daemon fairness/lifecycle/TLS/counters. The isolated
source-bind counter case also passed in two fresh network namespaces. Workspace
formatting and API-plan consistency passed; optional external API-source checks
were not run.

Complete baseline reference discovery ran 1,104 tests and reported 224 failures
and 53 errors, including stale source/mapping bindings. This was not a passing
suite, and the scoped additions do not repair all historical evidence. The
default evidence verifier still rejects the older integrated-forwarder runtime.

Candidate observations remain separate from reviewed MC/DC acceptance. Q045,
source classifications, mapping ambiguities, counterless functions and the
complete critical denominator remain open. S03 is not accepted for the current
extended scope.

The subsequent [evidence qualification repair](EVIDENCE-QUALIFICATION.md)
separates historical mutation tests from default current-runtime qualification
and corrects the missing EDE source-root propagation. It leaves source-pinned
integrated replay and structural acceptance obligations unchanged.

The [mapping supplement](current-refresh-1773846f/MAPPING-DISPOSITIONS.md)
subsequently separates four unlinked zero-counter mappings from their
counter-bearing CFGs. Two of those symbols still have duplicate physical
counter blocks. This narrows the mapping diagnosis without transferring counts
or closing operational condition-pair and independent-review obligations.

The [listener socket campaign](listener-socket-pairs/README.md)
uses the unique physical block for `socket_matches` to link four candidate
pairs to twelve reconstructed profiles and twelve ordinary daemon controls.
These shared S03/S04 observations leave Q045 and independent review open.
