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
| P2 UDP batching | Matched adapter evaluation completed; no variant met the adoption threshold | Production integration remains deferred; a later proposal requires daemon workloads |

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

Follow-up work will audit retained admission-option profiles against their
actual executable and publish source-matched isolated observations, regression
controls and reproducible commands. Candidate observations remain separate
from reviewed MC/DC acceptance. Q045, source classifications, mapping
ambiguities, counterless functions and the complete critical denominator
remain open. S03 is not accepted for the current extended scope.
