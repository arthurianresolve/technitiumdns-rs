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

## File and function reconciliation

The [reconciliation](release-reconciliation.json) supersedes the open attribution
labels in the original map. The pinned LLVM 23.1.5 file view contains 449 records.
For each of 12 profiles, the collector removes one matching file record for
each of the 355 function branches, preserving multiplicity, full span, branch
kind, file IDs and both counters. It checks the symbol and branch index against
the original map. At each of the 94 remaining coordinates the named function
view reports exactly one `[Folded - Ignored]` branch. Each is a separate
zero-entry symbol with no exported function branches. The file record has
zero counters and the same span as its live counterparts. No residual file
records remain. A zero count alone never identifies a folded branch.

The [collector](../../tools/decision-coverage/s03_reconcile.py) requires a
symbol-specific view because LLVM merges instantiations in the file view.
For example, the generic `DispatcherpppE8dispatch` entry at engine line 244
is folded. The configured and native dispatcher instances remain separate,
including when neither has been called. A folded entry earns no pair.

## Daemon pairs

The [ledger](daemon-branch-ledger.json) joins each slot to the zero-based site
and occurrence indices in the frozen [map](release-occurrences-8c8778e.json).
It links 26 previous pairs, 52 from the [first matrix](daemon-matrix.json),
38 from the [stream matrix](daemon-streams.json) and two outer
`is_some_and` guards from the [source address trials](egress-source-daemon-pairs-72b75e2.json).
Those outer guards compare valid and unspecified addresses with the other
family absent. The closure operands have their own slots.
The [admission cases](daemon-admission.json) add 24 pairs. Four write-loop
pairs use distinct cases from the first two matrices. The
[upstream cases](daemon-upstreams.json) add 19 pairs and the
[listener cases](daemon-listeners.json) add 14. This gives 170
unique-cause-compatible pairs. The nine previous source-validation pairs
use the separate masking rule.
Counts below describe candidate slots only. Independent review is pending.

| Scope | Folded memberships | Unique-cause-compatible | Masking | Unpaired slots |
| --- | ---: | ---: | ---: | ---: |
| S03-RECURSE | 9 | 20 | 0 | 4 |
| S03-UDP | 12 | 20 | 0 | 17 |
| S03-UDP-DEST | 10 | 8 | 0 | 4 |
| S03-EGRESS | 17 | 30 | 9 | 57 |
| S03-EARLY | 46 | 72 | 0 | 90 |
| S03-TLS-POLICY | 1 | 20 | 0 | 4 |

This six-scope table belongs to the historical release mapping above. The
later [current-source UDP destination edge record](udp-destination-edge-current.json)
adds six D04/D07/D10 candidate pairs for binary `caff4a41…`; it does not
change this table's denominator or earn coverage credit. Those pairs remain
pending independent review, and current-source obligations outside the three
captured sites remain open.

There are 176 unpaired compiled occurrences at 84 source coordinates.
In these five matrices 51 have no evaluated outcome, 67 lack a true result
and 53 lack a false result. The remaining five show both outcomes. Two
HTTP/2 handshake guards lack a negotiated stream on failure. A DoT cache
miss leaves no socket for a quietness check. Two IPv4 cases have no IPv6
binding for the mapped-address predicate. A skipped value cannot be proven
constant in any of these five cases.

The [source notes](../../tools/reference/s03_open_sites.py) supply each open
ledger row with the constraint or the missing observation. No row is
excluded. For example, the four remaining recursion slots belong to the
`Unconfigured` dispatcher. Its [lookup](../../crates/tdnsd/src/dns.rs#L368)
always returns `None`. The [default route](../../crates/tdns-engine/src/lib.rs#L27)
maps this to `Miss`, so a referral only exercises the native copy. An
unobserved compiled copy still requires caller and reachability review.

Of the 51 unevaluated slots, 38 have zero entries to the named compiled
function across the five matrices. For 13 the function ran but the branch
did not. The latter are the four referral operands (`4.0` through `7.0`),
HTTP/3 URI body checks (`34.0`, `34.1`), DoT reaper checks (`66.0`, `67.0`),
DoT ALPN fallback (`93.0`), UDP receive error classification (`99.0`),
task failure classification (`128.0`), wildcard send retry (`145.0`) and
EDNS removal (`155.0`). These are matrix observations only. A zero entry
count cannot establish that the compiler removed a function.

## Repeated cases

The five matrices contain 195 distinct case IDs and 390 profiles.
Each of the first 53 cases ran twice in fresh daemon processes in an isolated
Linux network namespace. The [stimuli and expectations](../../tools/reference/s03_stimuli.py)
use synthetic local peers, including a namespace-local address from TEST-NET-1.
Each case key is the lowercase suffix of its `S03-MATRIX-*` ID. The outcome
tuple contains exit code, wire hex or peer observation, stderr and the count
at the controlled UDP peer on port 54054. A ready-only case checks listener
startup and shutdown. It cannot establish an encrypted upstream exchange.
The [verifier](../../tools/reference/verify_s03_matrix.py) reconstructs the
ordered decision vectors for each pair and both repeats. An omitted slot in
the sparse counts has zero entries and zero outcomes. Skipped operands require
a named function invocation. Each recorded triple is true, false and entry
counts. For D02 every poll uses the same immutable socket binding. For D05
and D06 there is one branch evaluation despite repeated receive attempts.
For TCP the successful first read precedes the EOF that exits the loop.

The [stream cases](../../tools/reference/s03_stream_stimuli.py) run 51
scenarios twice. Each `S03-STREAM-*` ID gives the dispatch mode, transport
and variant. They compare DNS bytes, connection close or reset codes, HTTP/3
responses and TLS negotiation. DoQ length, minimum size and ID cases change
one operand at a time. Only one stream succeeds before the terminal accept
error. The HTTP/3 overflow check returns 413 at the first excess chunk.
The verifier requires a single true result for that terminal chunk and
compares it with a single small chunk. It rejects mixed symbols, unexpected
short circuits, duplicate profiles and inconsistent repeats.

The [admission inputs](../../tools/reference/s03_admission_stimuli.py) run
42 cases twice. Each `S03-ADMISSION-*` ID identifies the mode, transport
or startup option, and variant. The first client stays active while the
second encounters a limit of one or two. UDP waits for the upstream query,
TCP holds the sockets open before the first byte, and DoQ keeps the first
connection open after the handshake. For startup, only the second flag or endpoint can encounter
an already set option or trust store. The wildcard UDP cases check the
specified unicast and multicast destinations (D08), then isolate the sole
unicast read retry and the multicast invalid-data exit (D09). The retry on
the subsequent multicast poll earns no separate credit.

For TCP, PROXY TCP, DoT and DoQ each write-loop pair compares the first
nonempty slice check in a native case with the final empty check in a
separate configured case. Each call writes one whole DNS frame. Every
successful write advances the slices and only the empty check exits.
The verifier checks one frame entry, one terminal check, no zero-byte
writes and matching payload bytes at the peer.

The [upstream inputs](../../tools/reference/s03_upstream_stimuli.py) run 23
cases twice. Each `S03-UPSTREAM-*` ID gives the forwarder protocol and
variant. The synthetic peer verifies the question and records the selected
source, protocol and connection count. Two distinct names require two
exchanges in reuse cases. A peer closing after its first reply forces a
second DoT connection. The control keeps the connection open. Separate
cases change the echoed question or TC while preserving the other input.
Both must produce SERVFAIL on the client wire.

For section counts, the small control has four matching comparisons at
every invocation of `encode_exact`. The two large MX responses each have
one failing bounded encoding. One loses answer records with no authority
or additional data in the input. The other retains the answer and loses
additional addresses. The three other invocations must have no mismatches.
A large NS response with the same additional addresses isolates the
query-type guard in the glue-removal decision.

The [listener inputs](../../tools/reference/s03_listener_stimuli.py) run 26
cases twice. Each `S03-LISTENER-*` ID gives the dispatch mode, listener
and variant. For each of eight TCP listener instances a temporary soft
descriptor limit on the isolated daemon produces either one or four
consecutive accept errors. The verifier checks the logged retry numbers
and counters on both guards. Retry three is the only false power-of-two
test. The collector restores the limit before shutdown. The other cases
vary immediate PROXY trust, compare HTTP/2 shutdown with a request and
hold the HTTP/2 stream window at zero until the daemon cancels the write.

## Reproduction

Reproduce with the pinned binary and toolchain. The capture prints its private
run directory. Keep profiles and certificate material outside Git.

```sh
python3 tools/decision-coverage/s03_reconcile.py --udp-run .reference/s03-daemon-udp.h4wetgex --recursion-run .reference/s03-daemon-recursion.ho6aycs7
unshare -Urn python3 tools/decision-coverage/s03_matrix.py
python3 tools/decision-coverage/s03_matrix.py --replay .reference/s03-matrix.b8qghekx
# Stream and admission capture require aioquic 1.3.0 in the capture environment.
unshare -Urn python3 tools/decision-coverage/s03_streams.py
python3 tools/decision-coverage/s03_streams.py --replay .reference/s03-streams.h955419_
unshare -Urn python3 tools/decision-coverage/s03_admission.py
python3 tools/decision-coverage/s03_admission.py --replay .reference/s03-admission.huv87qm0
# Upstream and listener capture require h2 4.3.0.
unshare -Urn python3 tools/decision-coverage/s03_upstreams.py
python3 tools/decision-coverage/s03_upstreams.py --replay .reference/s03-upstreams.h5qflrzh
unshare -Urn python3 tools/decision-coverage/s03_listener_limits.py
python3 tools/decision-coverage/s03_listener_limits.py --replay .reference/s03-listeners.2b4b6y1a
```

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
