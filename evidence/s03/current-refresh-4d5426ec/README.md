# S03 current-source cohort at `4d5426ec`

The [execution record](../../material-improvements/s03-4d5426ec-execution.json)
retains capture identities, excluded setup attempts and private log digests.

The Rust 1.99.1 ordinary build and separate optional condition-instrumented
build retain their actual identities. Inventory covers 213 Rust source files,
28,942 source facts and 3,449 compiled branch occurrences. Fifteen inventory
controls and full raw reconstruction pass. Mapping reconciliation passes
13 controls, retains seven ambiguous exported names and leaves 128
counterless functions unmeasured.

The ordinary two-interface baseline checks 16 replies, four daemons and seven
controls. Admission adds 20 processes, four candidate pairs, 26 controls and
ten raw reconstructions. Listener selection adds 24 processes, four candidate
pairs, 26 controls and twelve raw reconstructions. HTTP adds 72 processes,
three candidate pairs and 36 raw reconstructions across HTTP/2 and HTTP/3.
This publication uses the successful user-requested retry; the first successful
72-process HTTP run remains retained separately. ECS adds eight processes and
four raw reconstructions. Quiescence adds 48 processes and 24 raw reconstructions.
The selected cohort denominator is **176 distinct daemon processes**, including
the ordinary baseline. The additional successful HTTP run brings total new
executions to 248; it is not counted twice in the selected denominator.

The raw reader layout was derived from the exact ELF and matched against
22 independently retained admission/listener profiles. Eight layout corruption
controls reject wrong identities, relocations, framing and section bytes.
The initial listener audit stopped on an unregistered image after its application
captures completed; its corrected audit passes without recapturing those daemons.
Initial HTTP setup lacked aioquic and stopped before daemon launch. A task-local
pinned environment supplies aioquic 1.3.0 and h2 4.3.0. All failed setup/audit
attempts and successful replacements are retained in the execution record.

The selector advanced only after all ten owning files were complete. Candidate
pairs, source-value completion proofs, the HTTP streamed upper bound, independent
review, a complete critical denominator and slice acceptance remain open. No
accepted MC/DC pairs, global counter exclusions or performance claims are granted.
Raw profiles, binaries, keys, certificates and process logs remain outside Git.
