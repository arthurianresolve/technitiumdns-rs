# Duplicate mapping names and physical counter copies

`S03-MAPPING-DISPOSITION-001` explains the four duplicate names retained by the
[fresh inventory](README.md), without changing that frozen inventory or its
zero pair-credit fields. The [supplement](mapping-dispositions.json) retains
the exact function records, referenced filename tables, decoded counter
expressions, source spans and every physical counter record.

Each name has one nonzero CFG mapping and one zero-CFG mapping for the same
branch spans. The latter has no expressions, no counter references and no
linked physical counter record. Its counters are literal zero metadata. It
must not be treated as an observed false result, an unexecuted measured
condition, an accepted exclusion or another instrumented copy.

| Function | Exported branches | Counter-bearing CFG mappings | Physical counter blocks | Remaining attribution |
| --- | ---: | ---: | ---: | --- |
| `DomainZones::has_patterns` | 2 | 1 | 1 | Unique physical block; isolated observations and source/rule review still needed |
| `Pool::ecs_maximum` | 1 | 1 | 2 | Each physical copy remains separately unmeasured |
| `doh::validate_dns_size` | 2 | 1 | 2 | Each physical copy remains separately unmeasured |
| `selector::socket_matches` | 4 | 1 | 1 | Unique physical block; isolated observations and source/rule review still needed |

This gives a mechanical source/CFG explanation for all four duplicate names.
It does not resolve evaluation attribution for the two symbols with duplicate
physical blocks. No aggregate export count is assigned to either copy. Six
exported branches belong to unique physical symbols; three belong to the two
duplicate symbols. Those are metadata counts, not a critical denominator or
coverage total.

The 120 counterless functions remain unresolved. They have nonzero CFG hashes
and 458 exported branch records; the zero-placeholder explanation does not
apply to them. Missing counters remain distinct from measured zero events.
Source-only, generated and vendor responsibilities still require classification.

## Decoder scope and verification

The [bounded reader](../../../tools/reference/s03_mapping_payload.py) follows
the LLVM 23.1.5 filename-table, ULEB128, counter-expression and region encodings.
The binary uses `CovMapVersion::Version7`, whose stored numeric value is 6.
The [upstream reader](https://github.com/llvm/llvm-project/blob/llvmorg-23.1.5/llvm/lib/ProfileData/Coverage/CoverageMappingReader.cpp)
and [format definitions](https://github.com/llvm/llvm-project/blob/llvmorg-23.1.5/llvm/include/llvm/ProfileData/Coverage/CoverageMapping.h)
are identified by blob digest in the report. These explain the format; they
do not establish compiler or tool qualification.

The supported function subset has one virtual file and code, skipped, branch
and gap regions. Expansions, multiple virtual files, MC/DC regions and unknown
encodings are rejected. The parser bounds decompression, integer sizes and
expression references; it rejects cycles, conflicting operations, malformed
spans, truncated records and trailing bytes. Identical repeated filename
records retain all physical offsets. Function records are never merged.
An initial recursive expression walk exhausted Python's call stack on a valid
1,500-expression chain. The corrected traversal is iterative; regressions cover
both that acyclic chain and a cycle at its end. Failing and corrected logs
remain under `.reference`.

Raw reconstruction rehashes the exact instrumented executable and LLVM tools,
repartitions the entire physical counter array with the retained counter
reader, and requires identical mapping/CFG/block identities to the inventory.
It then decodes the selected function and filename records directly from the
ELF. All nine branch spans match the corresponding export occurrences. A
separate `llvm-cov show` rendering of each function also matches all nine spans
and the retained startup counts. Startup counts confer no operational pair
credit and cannot distinguish duplicate copies.

The original inventory remains at source
`1773846f0769d4642aa1a82e06cb0e51c7d38d47`, instrumented binary SHA-256
`63f631dc962a1a533bec64971075fa79843605486918467d740a65e38e5ccd3c`.
The production runtime is unchanged. The new record is compiled metadata from
that retained synthetic build; it contains no DNS captures, keys or deployment
configuration. Raw build artifacts and LLVM renderings remain outside Git.

```sh
python3 tools/reference/s03_mapping_dispositions.py
python3 tools/reference/s03_mapping_dispositions.py --work RETAINED_BUILD
PYTHONPATH=tools/reference python3 -m unittest test_s03_mapping_dispositions
```

The first command validates the submitted metadata and its rejection controls.
The second also reconstructs it from the retained executable. The default
evidence verifier invokes this supplement after the inventory. It retains
the current-runtime guard and still rejects the older integrated-forwarder
evidence. Independent format, source, mapping and observer review, actual
isolated pairs, Q045 and complete critical classification remain open.
S03 is not accepted for the extended scope, and no MC/DC percentage is claimed.

The [verification record](mapping-validation.json) binds the final tool sources,
reports, commands and retained log digests. All 17 focused tests, 13 report
rejection controls, raw ELF reconstruction and four LLVM renderings passed.
The complete reference suite passed 1,151 tests with zero failures, errors or
skips. API-plan consistency passed; optional external source comparisons were
not run. The separate default evidence gate still exits with its recorded
integrated-forwarder freshness rejection.
