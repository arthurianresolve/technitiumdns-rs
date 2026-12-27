# Current transport source cohort

The optimized instrumented daemon at `e36353e1` binds the full crate tree
after Q046 regression `68dc24e0`. The rebuilt inventory accounts for
186 Rust files, 25,251 source facts, 82 compiler inputs and 79 emitted
project files. Across 2,448 spans, 3,542 LLVM branch records reconcile
to 3,227 occurrences and 315 named folds. Unresolved file records are
zero. Five ambiguous mappings and 122 counterless functions remain visible.

This inventory grants no accepted pairs, release denominator or coverage
percentage. Fresh controls completed: four ordinary daemons returned all 16 UDP replies
across two client links; CLI admission ran 10 instrumented and 10 ordinary
processes; listener controls ran 12 of each; HTTP/2 and HTTP/3 ran 36 of
each. Candidate pair and rejection checks retain their scoped results.
The HTTP counter records are 4926 for streamed bodies and 7699 for
headers/URIs. The raw layout and records are pinned to executable SHA-256
`17f471c5764060613e14bc0c88e0c4bcaeb47c85ab61c2d0e90110a5d38e8841`.
An initial HTTP launch lacked h2; it was excluded before any observations.
The full capture uses a task-owned environment with h2 4.3.0 and aioquic
1.3.0. Earlier rejected attempts and archives remain separate.
Independent source, tool, observer and acceptance review remain open.

The new image has three symbols with duplicate physical counter blocks
and two unique symbols. `ConnectionBudgetSnapshot::quiescent` now has two
blocks. Both stay visible and uncredited. The current-layout regression
assertions were reconciled to those raw ELF/profile records; historical
cohort bytes and their digests remain unchanged.

[Quiescence-copy reconciliation](QUIESCENCE-COPIES.md) adds 48 fresh
ordinary/instrumented controls that attribute the two blocks separately to
explicit-forwarder and native-resolver reporting. Counts remain separate and
no accepted MC/DC pairs are granted.
