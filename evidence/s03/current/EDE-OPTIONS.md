# EDE payload length in both compiled retain copies

The [EDE report](ede-options.json) adds five controlled wire cases, each run
twice on the archived instrumented daemon, the same daemon under hardware
observation, and the packaged MSRV daemon: **30 application processes**.
Two additional startup controls reject a changed code digest before readiness.
The two mapped retain-loop copies have separate candidate length pairs.
Together they support one shared source slot, `375.0`, pending independent
instruction, observer and pair review. The aggregate macro at `374.0` and
the non-EDE guard at `373.0` receive no pair credit.

The runtime baseline remains `b83dc4c1d5e3988b8b2f29c58f5455eb5e065b52`,
crates tree `613e189257e2c0967dc5286740babf1ca485882e`, with daemon SHA-256
`493e70618f768725985fab6eafdc209490c0b61581245f1352d949c011061324`.
No production Rust, root manifest, lockfile or toolchain input changed.
The ten traced profiles extend the shared replay from 1,140 to 1,150;
the ten untraced instrumented controls stay separate. Ordinary-build
behavior supplies a functional control and transfers no coverage.

## Independent application assertions

The [fixture module](../../../tools/reference/s03_ede_options.py) prescribes
the complete query, peer replies and expected client replies before capture.
Each query has one IN A question, RD set, and an empty version-zero OPT with
payload limit 1232. The peer returns one `192.0.2.53` A record with TTL 60.
Valid EDE has the two-byte information code 15; short EDE has one byte `00`.
The non-EDE control has outer option code 16 and bytes `000102`.

| Case ID | Peer options, in order | Expected client options |
| --- | --- | --- |
| `S03-EDE-OPTIONS-VALID` | Valid EDE | Same valid EDE |
| `S03-EDE-OPTIONS-SHORT` | Short EDE | Empty OPT |
| `S03-EDE-OPTIONS-COMPACT-VALID` | Short EDE, valid EDE | The valid EDE |
| `S03-EDE-OPTIONS-COMPACT-SHORT` | Short EDE, short EDE | Empty OPT |
| `S03-EDE-OPTIONS-OTHER` | Non-EDE control | Same non-EDE option |

All cases retain the exact NOERROR A answer. Each independently configured
peer observes one exact query and sends its prescribed reply. The collector
checks readiness, reply source, both sockets and a 300 ms quiet window. It
rejects extra peer work or client replies. Every application process exits
normally with no stderr.

These are intended Rust behavior checks, not new C# parity measurements.
The existing `S05-POS-EDE-ADMISSION` entry in the
[deviation register](../../../technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv)
records the original short-EDE SERVFAIL versus the intended retained Rust A
answer. The [earlier paired observations](../../s05/RESOLVER-POSITIVE-EDE.md)
retain their original scope. New multi-option cases have no new paired
original observation. This campaign neither changes behavior nor approves
that pending compatibility decision.

## Source, code and invocation binding

The [source census](source-syntax.json) supplies the complete
`discard_malformed_response_ede` body, its retain closure, enclosing OR
expression and opaque `matches!` source. The guard span is exactly
`data.len() < 2`. The parser did not expand the macro. The separately
reviewable predicate model is:

```text
!(key_unknown && key_code_15)
    || !(option_unknown && option_code_15 && length_lt_2)
```

The actual closure has linked counters but no standalone code symbol.
Its code is in a 509-byte `Vec::retain` instantiation. ELF symbols, code
bytes, exact instruction sequences and the linked five-counter partition
bind the host and the closure's source-profile identity. The host contains
two predicate copies: a prefix scan before the first removal and a
compaction scan after a removal. Their entry offsets are `+0x54` and
`+0x128`; the host entry is `+0`, and normal return is `+0x1fc`.

Both copies check the key's Unknown discriminant and code 15, the option's
Unknown representation and code 15, then the payload length. The report
retains every instruction from each callback entry through its branch on
the predicate result. Only profile counters are written in that predicate
sequence; there are no intervening calls or tuple mutations. The complete
host bytes are pinned by digest. This is a mapping for this executable,
not a generic enum layout or source-condition denominator.

The [GDB observer](../../../tools/decision-coverage/s03_ede_gdb.py) uses four
hardware probes: host entry, each callback copy, and normal return. It
records normalized thread/invocation IDs, ordered input indices, actual
tuple metadata and payload bytes, and the retained vector at return.
It checks the complete host code at startup, every entry and every return.
It rejects nesting, excessive vectors or payloads and incomplete invocations.

The probes observe callback entry values rather than stopping at each
comparison. Evaluation states follow from the fixed pure instruction path,
the observed tuple and the preceding check results. Raw source-counter
outcomes independently corroborate the complete callback sequence, and
untraced controls have the same counts and application results. This relies
on the mapped instructions, exclusive tuple ownership and the observer's
memory reads. GDB's memory view is not physical-memory attestation; hardware
stops also affect scheduling. General concurrency and other layouts remain
outside this experiment.

## Measured outcomes and two distinct pairs

For each trial the `(true, false, callback entries)` triples are:

| Slot | Valid | Short | Compact valid | Compact short | Other |
| --- | --- | --- | --- | --- | --- |
| `373.0`, non-EDE key | `(0,2,2)` | `(0,1,1)` | `(0,3,3)` | `(0,2,2)` | `(2,0,2)` |
| `374.0`, negated full macro | `(2,0,2)` | `(0,1,1)` | `(2,1,3)` | `(0,2,2)` | `(0,0,2)` |
| `375.0`, payload shorter than two | `(0,2,2)` | `(1,0,1)` | `(1,2,3)` | `(2,0,2)` | `(0,0,2)` |

The zero outcomes in OTHER are measured skips inside entered callbacks.
The negated macro includes its guard; it is not merely an enum-constructor
counter. Short EDE therefore supplies its previously absent false outcome.
That aggregate outcome cannot be credited to each implicit check.

Across the observed trials there are 20 complete retain entries/returns and
20 callback entries: 16 prefix and four compact. Length is true eight times,
false eight times and skipped four times. Each process filters the upstream
reply, then its client copy. After a short-only first pass the second
retain invocation is empty; it supplies no callback or condition value.

- The prefix candidate selects input index zero of the first retain
  invocation in VALID and SHORT. Both key checks and both option checks
  are evaluated true; only length and the retain decision change.
- The compact candidate selects input index one of the first retain
  invocation in COMPACT-VALID and COMPACT-SHORT. Both start by removing
  the same short EDE, so both reach the same compact code copy. The four
  non-target checks are again evaluated true; length and outcome change.

Each endpoint retains its own case, trial, profile, host invocation, input
index and code-copy identity. The mixed counts in COMPACT-VALID cannot
identify its target by themselves. Ordered hardware events and immutable
tuple values supply that attribution. Neither copy borrows the other's
pair or an observation from the older 1,140 profiles.

## Reproduction and limits

Set `$capture` to a new directory under `.reference` for initial capture,
or the retained capture directory for exact replay.

```sh
unshare -Urn python3 -B tools/decision-coverage/s03_ede_observer.py \
  .reference/nightly/release/tdnsd \
  .reference/package-a/x86_64-unknown-linux-gnu/release/tdnsd "$capture"
python3 -B tools/decision-coverage/s03_ede_observer.py \
  .reference/nightly/release/tdnsd \
  .reference/package-a/x86_64-unknown-linux-gnu/release/tdnsd "$capture" --replay
PYTHONPATH=tools/reference python3 -B -m unittest test_s03_ede_observer
```

The qualified capture is retained at `.reference/ede-observer-source-pinned-v3`.
Raw profiles, ELF output, disassembly, debugger/process logs and memory
observations remain outside Git. Only normalized synthetic observations
and development tooling are committed. The initial prototype and a capture
rejected for changed checker inputs remain excluded; the fixed-input
capture and exact raw replay agree.

The shared collector reads `ede-options.json` and the ten corresponding
traced profiles under `ede-options/`. Preserve byte-identical copies of
the committed source reports before running its full capture/replay.
The new source-validation adapter delegates all existing candidates to the
retained crosswalk validator and checks this macro guard through its own
source/code/observation binding. Structural crosswalk artifacts and all
previous pair definitions remain unchanged.

Independent review remains pending. Constructor/code false paths, key
coupling at `373.0`, the aggregate pattern at `374.0`, unmatched release
copies, counterless functions, the full critical denominator and slice
acceptance remain separate obligations. Reopen these candidates when source,
executable, compiler, mapping, observer, fixtures or attribution rules change.

The new control also exposes both outcomes at S05-owned slot `435.0`;
that cache-option decision retains its own pattern and callback obligations.
The shared ledger has 102 candidates and 670 open slots, including twelve
with both outcomes but no pair. Three of those affect S03. These counts
include other owners and are not a full critical-denominator claim.

On integrated baseline `6da90bb5` plus this increment, all 932 offline
evidence tests and 97 focused observer/measurement/pair/source controls
passed. The complete 1,150-profile raw rebuild matched the shared report
byte for byte. All 1,140 original profile observations, linked/raw record
layouts and 101 earlier pair definitions are unchanged. Final S03 checks
also passed after preserving the ledger's original JSON formatting.
After integrating `dev` through `c9be1001`, the combined verifier passed
all 944 tests. Root formatting, plan consistency and 490 local file
links in the five updated documents passed their checks. These are
engineering checks; independent observer, mapping, pair and compatibility
review remain pending.

The excluded v2 capture records a checker-source change during collection.
Its prior verifier bytes were recovered with an exact match to the retained
input digest and saved as `verifier-during-capture.py` beside that run.
Only that checker file differs from its capture manifest. No normalized
accepted report was produced; the fixed-input v3 capture and replay supply
the published observations.
