# Actual daemon ECS pattern guards and a length-condition candidate

The [hardware-observer report](ecs-pattern-hardware.json) maps the length and
constructor comparisons behind shared slot `334.0` in the archived default
Linux daemon. It records their actual instruction operands and invocation
boundaries, supplies one candidate pair for length equality, and keeps the
constructor's missing false outcome visible. Independent mapping and observer
review remain pending. The aggregate slot remains open; this report supplies
no release denominator, percentage or infeasibility disposition.

The executable is unchanged: SHA-256
`493e70618f768725985fab6eafdc209490c0b61581245f1352d949c011061324`,
source baseline `b83dc4c1d5e3988b8b2f29c58f5455eb5e065b52`,
crates tree `613e189257e2c0967dc5286740babf1ca485882e`.
All instruction and layout facts are restricted to this executable. The
packaged 1.99.1 daemon supplies application controls and no transferred
coverage. No production Rust, dependency or root build input changed.

## Source and compiled mapping

The [structural source root](PATTERN-STRUCTURE.md) is
`[EdnsOption::Subnet(subnet)]`. Its three syntax nodes do not form a condition
denominator. The observer separately binds two compiled checks to that root
in the synchronous `Datagram::ecs_option` body. The source crosswalk retains
its syntax-only scope; this separate report carries the bounded machine
mapping and measurements.

The collector resolves both indirect method calls through the ELF relative
relocations and actual function symbols: `Edns::options` and `OPT::get_all`.
It pins their code digests, the complete helper's 703-byte code digest and
the exact instruction prefix. It also checks the single normal return and
the helper's linked block at counter index 83,505, with ten counters and CFG
hash `0xc7fd9c0bbeb64b34`. The ordinary source branch remains the aggregate
LLVM occurrence; no artificial child LLVM records are introduced.

| Helper-relative offset | Actual instruction relationship |
| --- | --- |
| `+0x2b`, `+0x3e` | Resolved calls to `options` and `get_all` |
| `+0x44`, `+0x49` | Load the returned vector's reference array and length |
| `+0x4e` | Compare the length register with one |
| `+0x52` | A failed length comparison jumps to `+0xcd` |
| `+0x54`, `+0x57` | Load the first option reference and the constructor comparison constant |
| `+0x61` | Compare the option's first word with `0x8000000000000001` |
| `+0x64` | A failed constructor comparison jumps to `+0x23d` |
| `+0x6a` | Increment helper counter 2 after both checks succeed |
| `+0x26f` | The single normal return instruction |

The two sequential comparisons implement the pattern's AND relationship.
The failed edges have different compiled destinations. The first word is
called the tag in this report because it is consumed by this exact compiled
comparison. This is not a stable Rust enum ABI or a layout rule for another
compiler, build, type or compiled copy.

## Instruction observations and application controls

The [GDB script](../../../tools/decision-coverage/s03_ecs_pattern_gdb.py)
requires four hardware probes: entry, length comparison, constructor
comparison and normal return. Each event retains a normalized thread and
invocation ID. In these entered EDNS cases, every entry must have one
matching return, one length event
and a constructor event exactly when length is one. Nested or partial
invocations fail validation. The observer reads registers and memory; it
does not call an application function or write an option value.

At startup and every helper entry/return, it compares GDB's memory view of
the complete helper with the pinned code digest. The probe objects must
report hardware breakpoint type. These checks bind the observed helper and
its probes; GDB's memory view is not an independent attestation of physical
memory and can abstract its own software breakpoints. GDB also changes
scheduling and uses debugger machinery outside this helper. The controls
support only the recorded application results and helper observations, not
general timing or noninterference claims.

The campaign reuses the independently prescribed [ECS wire cases](ECS-OPTIONS.md):
empty OPT, one canonical ECS, duplicate canonical ECS and a surplus-byte ECS.
Every case runs twice in three fresh processes: ordinary packaged daemon,
untraced instrumented daemon, and instrumented daemon under the observer.
That is 24 application processes and 16 distinct raw profiles. Two additional
fresh rejection controls change only the expected helper code digest and
must fail before application readiness, profile creation or a completed trace.
All observed replies, peer work and mapped helper counts match their untraced
controls. Full query/reply bytes, source matching and the bounded quiet
window use the existing independent fixture contract. Original malformed-ECS
compatibility observations remain missing.

The two trials together record:

| Observation | Count |
| --- | ---: |
| Complete helper entries / normal returns | 62 / 62 |
| Length equals one: true / false | 30 / 32 |
| Constructor comparison: true / false / skipped | 30 / 0 / 32 |

The surplus-byte case has zero helper entries and no instruction events;
its helper raw record still exists. Empty OPT has 14 complete entries per
trial with length zero and no first element. One ECS has 15 entries with
length one and a successful constructor comparison. Duplicate ECS has two
entries with length two, no executed constructor comparison and a separately
read first tag equal to the compiled comparison constant.

## Candidate pair and remaining obligation

`S03-ECS-PATTERN-HARDWARE-SINGLE` and
`S03-ECS-PATTERN-HARDWARE-DUPLICATE` identify the first complete helper
invocation in each observed process:

| Endpoint | Length | Executed trace | Independently observed first tag | Completed formula | Pattern outcome |
| --- | ---: | --- | --- | --- | --- |
| Single | 1 | `TT` | Same as constructor constant | `TT` | True |
| Duplicate | 2 | `F-` | Same as constructor constant | `FT` | False |

Both fixed queries contain canonical Subnet options. The duplicate case has
a real first element even though the program skips its constructor check.
The observer reads that element at the length instruction. The intervening
compiled instructions do not mutate it; the synchronous source operates on
shared references to the immutable options. The changed length and pattern
outcome therefore have a fixed true non-target value in these concrete
invocations. Empty OPT is not used as this endpoint: it has no first element
from which to establish that skipped value.

The constructor's false edge remains unexercised. Its typed feasibility and
the observer's false-edge control need separate review. The dependency's
public tuple storage alone does not establish a reachable wrapper input;
the complete decoder, constructor, clone and mutation chain remains an open
source obligation. No condition is dropped or declared infeasible.

These child observations overlap aggregate slot `334.0`. They must not be
added to the 772-slot shared inventory or counted again for each slice owner.
The 1,140 earlier profiles supply no child observations here. Their reports,
all 101 existing aggregate candidates and the primary/supplementary ledgers
are unchanged. At this checkpoint the shared ledger had 101 candidates
and 671 open slots. The later [EDE campaign](EDE-OPTIONS.md) extended that
ledger separately. S03 acceptance remains open.

## Reproduction and retention

```sh
unshare -Urn python3 -B tools/decision-coverage/s03_ecs_pattern_observer.py \
  .reference/nightly/release/tdnsd \
  .reference/package-a/x86_64-unknown-linux-gnu/release/tdnsd "$work"
python3 -B tools/decision-coverage/s03_ecs_pattern_observer.py \
  .reference/nightly/release/tdnsd \
  .reference/package-a/x86_64-unknown-linux-gnu/release/tdnsd "$work" --replay
PYTHONPATH=tools/reference python3 -B -m unittest test_s03_ecs_pattern_observer
python3 -B tools/reference/verify_evidence.py
```

Initial capture requires a fresh work directory, the pinned binaries, GDB
and the recorded LLVM/objdump tools. Replay re-reads the retained traces and
raw profiles, verifies setup/control parameters and reproduces the normalized
report exactly. Ordinary offline verification needs none of those external
tools. GDB stays outside the daemon, required MSRV build and dependency graph.

Raw profiles and the full ELF metadata are retained as verified gzip archives.
The original raw profile is removed only after its captured digest and archive
round trip match. Helper-only coverage export reduces temporary output while
preserving all eight mapped helper slots, raw record identity and source spans.
Keep raw metadata, logs, traces and executables outside Git; commit only the
normalized synthetic report and engineering controls.

One exploratory run stopped after its first empty-case artifacts with exit 1
and no diagnostic. Re-exporting its retained profile passed; the cause remains
unreproduced. Disk headroom was constrained, and the final collector retains
compressed artifacts and narrower exports. The stopped run is excluded from
every candidate and total. A fresh complete campaign supplies this report.
The stopped run is retained locally at
`.reference/ecs-pattern-hardware-qualified`; its collector digest is
`5477d0412b042060d8b3fd744d0614bdf3930824b4e7bdfb13f285d702933440`
and its first observed profile digest is
`b214cca6c5e11b05ffd104e8b91ff164bdf9b5315eeb64d45ce5a02d4cc70b95`.
The earlier uncommitted collector bytes are not retained, leaving an exact
old-run reproduction gap. The complete capture and replay use the separately
retained `.reference/ecs-pattern-hardware-source-pinned` artifacts and the
collector sources committed with this report.

On integrated baseline `faa539452266f307bc9aef1b5ae10d97a9096b9f` plus this
increment, the full offline verifier passed all 890 tests. All 21 focused
ECS/observer controls passed. The 24-process application campaign, two live
rejection controls and complete raw replay agreed with the normalized report.
All existing source, measurement and aggregate-ledger reports remain
byte-for-byte unchanged. Plan consistency and all 235 local documentation
links passed. Runtime sources and root build inputs remained unchanged across
the incoming S05 integrations.
