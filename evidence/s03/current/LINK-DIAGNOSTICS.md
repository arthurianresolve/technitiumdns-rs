# Coverage maps, linker retention and missing counters

The [diagnostic report](link-diagnostics.json) inspects the exact retained S03
daemon and adds a small cross-crate compiler/linker control. It grants no daemon
pair, exclusion, critical denominator or coverage percentage. Independent
review of the diagnostic method remains pending.

## Observed distinction

The same instrumented library is linked into three control executables. Its
three single-condition functions are retained and called, inlined and called,
or varied by the link configuration. Each input runs twice in a fresh process
on both the pinned nightly and Rust 1.99.1: 24 application processes. Expected
outputs are specified independently as simple integer arithmetic.

| Varied function | Coverage map | Linked/raw profile record | True-input observation | False-input observation |
| --- | --- | --- | --- | --- |
| Unreferenced, discarded | Active nonzero CFG hash survives | Absent | `null` | `null` |
| Function pointer retained, never called | Same active map | Present | `[0,0,0]` | `[0,0,0]` |
| Retained and called | Same active map | Present | `[1,0,1]` | `[0,1,1]` |

Triples contain true, false and function-entry counts. A missing record is
distinct from zero even when LLVM's export displays zero for both. Linker
diagnostics identify removal of the varied function's code, counter and profile
data sections only in the discarded configuration. The library mapping hashes
and source occurrence identities remain unchanged across configurations.

The always-inlined helper has no standalone code symbol in any configuration,
but retains linked counters and both observed outcomes. Its active coverage
record coexists with a same-name zero-hash record. The diagnostic reader retains
both; the legacy pinned daemon reader and its original input bindings remain
unchanged.

## Archived daemon observation

The report examines all 669 release-inventory function names in executable
`493e70618f768725985fab6eafdc209490c0b61581245f1352d949c011061324`.
It reconciles the complete 47,512-record / 94,417-counter ELF partition without
gaps or overlaps and reproduces every selected linked block in the
[release inventory](RELEASE-INVENTORY.md).

All 100 function names without linked records also lack standalone function
symbols. Another 253 names with linked records lack standalone symbols. The
control demonstrates a concrete reason that symbol absence cannot establish
nonparticipation. Neither this pattern nor analogy with the control proves
that any particular daemon function was discarded. The 341 affected mapped
slots retain missing observations and open obligations.

Two rebuild attempts with unchanged production sources and the pinned nightly
produced the same SHA-256,
`41fa9b56666643d8663a691d63931ffaecdba7a95b65e750f4145b30fed25660`,
using split and compact spellings of the instrumentation flags. They did not
reproduce the archived executable. Exact original build provenance remains
unresolved; these attempts supply no replacement measurements or exclusions.
The archived executable was preserved and restored to its canonical capture
path. No archived profile was applied to either rebuilt executable.

## Reproduction and verifier controls

The collector pins the fixture sources, collector, validator, legacy ELF
reader, release inventory, compiler identities, flags and the exact
`llvm-readobj`, `llvm-cov` and `llvm-profdata` binaries. Capture and raw replay
must produce the same normalized report. Keep raw profiles, link logs and
executables outside Git.

```sh
python3 -B tools/decision-coverage/s03_link_diagnostics.py "$work"
python3 -B tools/decision-coverage/s03_link_diagnostics.py "$work" --replay
PYTHONPATH=tools/reference python3 -B -m unittest test_s03_link_diagnostics
python3 -B tools/reference/verify_current_transport.py
```

The default daemon path is `.reference/nightly/release/tdnsd`; `--daemon`
may select another copy only when its digest matches the pinned executable.
Use a fresh work directory for capture. The fixtures require the pinned
nightly with LLVM tools, Rust 1.99.1 and the Linux linker used by the control.

Twelve focused controls reject absence/zero substitution, discarded-counter
fabrication, changed source spans and indices, altered library CFG mappings,
missing linker evidence, reused profiles, incorrect application outcomes,
Boolean numeric substitutions, tool/input changes and premature coverage or
approval claims. Synthetic ELF controls also reject counter aliasing, gaps,
unclaimed counters, truncated maps, missing full symbols and changed CFG hashes.
The ordinary offline verifier validates this report and its aggregate digest
without running the optional compilers or the daemon.

On `601a52aa96bc709880282d571db02cb39866f6b5` plus this increment, all 768
offline evidence tests and 207 focused S03 controls passed. Fresh diagnostic
capture and raw replay agreed byte for byte; the fixture formatting check
passed on Rust 1.99.1. Production Rust source and root build inputs did not
change. These checks do not supply independent diagnostic or slice approval.
