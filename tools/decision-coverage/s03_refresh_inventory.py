#!/usr/bin/env python3
"""Fresh source/compiled inventory; preserve older ledgers and grant no pair credit."""
import argparse
from collections import Counter, defaultdict
import gzip
from hashlib import md5, sha256
import json
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'tools/reference'))
from runtime_source import validate_runtime_source
from s03_linked_counters import FUNCTION, PROFILE, extract
from s03_source_syntax import PARSER_SCHEMA, TOOL, Source, dep_info_sources, record_id
from s03_reconcile import named_folds


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


PARSER_ARTIFACT = 'parser-target/debug/tdns-source-inventory'


def retain_parser_identity(work):
    """Bind the exact executable that generated source facts to the build record."""
    build_path = work/'build.json'
    parser = work/PARSER_ARTIFACT
    require(parser.is_file() and not parser.is_symlink(), 'source inventory parser is missing or not a regular file')
    build = json.loads(build_path.read_bytes())
    retained = build.get('retained_sha256')
    require(isinstance(retained, dict), 'retained build digest map is missing')
    digest = sha(parser)
    recorded = retained.get(PARSER_ARTIFACT)
    require(recorded is None or recorded == digest, 'source inventory parser changed after its identity was recorded')
    retained[PARSER_ARTIFACT] = digest
    staged = build_path.with_suffix('.json.tmp')
    staged.write_text(json.dumps(build, indent=2)+'\n')
    staged.replace(build_path)


def localize_build_path(path, root, captured_root):
    if path.is_relative_to(root) or captured_root is None:
        return path
    try:
        relative = path.relative_to(captured_root)
    except ValueError:
        return path
    require('..' not in relative.parts, 'S03 relocated build path escapes checkout')
    return root / relative


def run(*args):
    return subprocess.check_output(args, cwd=ROOT)


def proposed_owners(path):
    # File-level review leads only. Shared helpers and vendor patches need
    # source/compiled-occurrence review before a critical denominator exists.
    if path.startswith('crates/tdns-transport/src/'):
        name = path.removeprefix('crates/tdns-transport/src/')
        if name.startswith('feed'):
            return ['S04-LISTS']
        if name.startswith('admission'):
            return ['S03-CLIENT-ADMISSION']
        if name.startswith('udp_destination'):
            return ['S03-UDP-DEST']
        if name.startswith(('crypto', 'tls')):
            return ['S03-TLS-POLICY', 'S03-EARLY']
        if name.startswith(('egress', 'connection_pool', 'dot_pool', 'doh_pool', 'doh_client', 'doq_client')):
            return ['S03-EGRESS']
        return ['S03-EARLY', 'S03-UDP']
    if path == 'crates/tdns-config/src/connection_pool.rs':
        return ['S03-EGRESS', 'S09-SETTINGS']
    if path.startswith('crates/tdns-resolver/') or path.startswith('crates/tdnsd/src/'):
        return ['shared-S03-S05', 'other-owner-review-required']
    return ['owner-review-required']


def linked_inventory(symbols, sections):
    (_, functions), (address, records), (start, counters) = sections
    mappings, ranges = defaultdict(list), defaultdict(list)
    offset = 0
    while offset < len(functions):
        require(offset+FUNCTION.size <= len(functions), 'truncated LLVM mapping header')
        name, size, cfg, _ = FUNCTION.unpack_from(functions, offset)
        end = offset+FUNCTION.size+size
        require(size > 0 and end <= len(functions), 'truncated LLVM mapping body')
        ref = name.to_bytes(8, 'little').hex()
        if ref in symbols:
            mappings[ref].append(dict(cfg=f'0x{cfg:016x}', section_offset=offset,
                                      mapping_sha256=sha256(functions[offset:end]).hexdigest()))
        offset = (end+7)&~7
    require(set(mappings) == set(symbols), 'missing LLVM function mapping')
    blocks = []
    require(len(records)%PROFILE.size == 0, 'LLVM profile record stride differs')
    for index, (name, cfg, delta, count) in enumerate(PROFILE.iter_unpack(records)):
        first = address+index*PROFILE.size+delta-start
        require(first >= 0 and first%8 == 0 and count > 0, 'invalid linked counter pointer')
        blocks.append((first, count))
        ref = name.to_bytes(8, 'little').hex()
        if ref in symbols:
            cfg = f'0x{cfg:016x}'
            require(any(row['cfg'] == cfg for row in mappings[ref]), 'counter CFG has no matching coverage record')
            ranges[ref].append(dict(cfg=cfg, first_counter=first//8, count=count, physical_record=index))
    cursor = 0
    for first, count in sorted(blocks):
        require(first == cursor, 'linked counter gap or overlap')
        cursor += count*8
    require(cursor == len(counters), 'incomplete linked counter layout')
    return dict(profile_records=len(blocks), counters=cursor//8,
                symbols={ref: dict(mappings=mappings[ref], counter_records=ranges[ref],
                                   attribution=('ambiguous; exported branches are not assigned to a CFG copy'
                                                if len(mappings[ref]) != 1 else 'single coverage record; no pair credit'))
                         for ref in symbols})


def collect(work, *, allow_relocated_artifact=False):
    build = json.loads((work/'build.json').read_bytes())
    commit = build['source_commit']
    validate_runtime_source(build['runtime_source'], ROOT, commit)
    binary = work/'target/release/tdnsd'
    require(sha(binary) == build['binary_sha256'], 'binary differs')
    for path, digest in build['retained_sha256'].items():
        require(sha(work/path) == digest, f'retained build input differs: {path}')
    dep_info_text = binary.with_suffix('.d').read_text()
    captured_root = None
    if allow_relocated_artifact:
        target = shlex.split(dep_info_text.split(': ', 1)[0])
        require(len(target) == 1, 'S03 relocated dep-info target differs')
        captured_root = Path(target[0]).parents[4]
    retained = dep_info_sources(ROOT, binary, dep_info_text,
                                allow_relocated_artifact=allow_relocated_artifact)
    llvm = Path(run('rustc', '+nightly-2026-11-09', '--print', 'sysroot').decode().strip())/'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    for name, digest in build['llvm_sha256'].items():
        require(sha(llvm/name) == digest, 'LLVM identity differs')
    parser = work/'parser-target/debug/tdns-source-inventory'
    require(build['retained_sha256'].get(PARSER_ARTIFACT) == sha(parser),
            'retained source inventory parser differs')
    parser_inputs = {str(p.relative_to(ROOT)): sha(p) for p in (ROOT/TOOL).rglob('*')
                     if p.is_file() and ('target' not in p.relative_to(ROOT/TOOL).parts)
                     and p.suffix in ('.rs', '.toml', '.lock')}
    files = {}
    paths = run('git', 'ls-tree', '-r', '--name-only', commit, '--', 'crates').decode().splitlines()
    for path in paths:
        if not path.endswith('.rs'):
            continue
        content = run('git', 'show', f'{commit}:{path}')
        if not allow_relocated_artifact:
            require(content == (ROOT/path).read_bytes(), 'source differs from pinned commit')
            parser_source = ROOT/path
        else:
            parser_source = work/'source-snapshot'/path
            parser_source.parent.mkdir(parents=True, exist_ok=True)
            parser_source.write_bytes(content)
        parsed = json.loads(run(parser, parser_source))
        require(parsed['schema'] == PARSER_SCHEMA and parsed['syn'] == '3.0.6', 'parser version differs')
        source = Source(content)
        for row in parsed['records']:
            start, end = source.location(row['location'])
            row['id'] = record_id(path, row)
            row['source_sha256'] = sha256(content[start:end]).hexdigest()
        files[path] = dict(source_sha256=sha256(content).hexdigest(),
                           source_facts=parsed['records'], proposed_owners=proposed_owners(path),
                           classification='unreviewed pre-cfg source; no exclusion or pair credit',
                           retained_compiler_input=path in retained,
                           llvm_file_records=None)
    raw, = json.loads((work/'export.json').read_bytes())['data']
    spans = Counter()
    vendor = {}
    for file in raw['files']:
        absolute = localize_build_path(Path(file['filename']), ROOT, captured_root)
        require(absolute.is_relative_to(ROOT), 'LLVM file outside selected source boundary')
        path = absolute.relative_to(ROOT).as_posix()
        require(path in files or path.startswith('vendor/'), 'unknown emitted source')
        require(all(len(b) == 9 and b[-1] == 4 for b in file['branches']), 'unsupported LLVM branch kind')
        if path in files:
            require(files[path]['llvm_file_records'] is None, 'duplicate LLVM file')
            files[path]['llvm_file_records'] = len(file['branches'])
            spans.update((path, *b[:4]) for b in file['branches'])
        else:
            require(path not in vendor, 'duplicate vendor file')
            vendor[path] = dict(source_sha256=sha(ROOT/path), llvm_file_records=len(file['branches']),
                                classification='vendor/project-owned patch boundary review required')
    functions, references, occurrences, unused = {}, {}, defaultdict(list), set()
    for function in raw['functions']:
        if not function['count'] and not function['branches']:
            unused.update((str(localize_build_path(Path(path), ROOT, captured_root)), function['name'])
                          for path in function['filenames'])
        selected = []
        for index, branch in enumerate(function['branches']):
            path = localize_build_path(Path(function['filenames'][branch[6]]), ROOT, captured_root)
            if not path.is_relative_to(ROOT/'crates'):
                continue
            path = path.relative_to(ROOT).as_posix()
            require(len(branch) == 9 and branch[-1] == 4, 'unsupported function branch kind')
            span = (path, *branch[:4])
            require(span in spans, 'function span absent from file export')
            occurrences[span].append([function['name'], index])
            selected.append(dict(branch_index=index, path=path, span=branch[:4],
                                 startup_true=branch[4], startup_false=branch[5]))
        if selected:
            name = function['name']
            require(name not in functions, 'duplicate exported function')
            ref = md5(name.encode(), usedforsecurity=False).digest()[:8].hex()
            require(ref not in references, 'ambiguous LLVM name reference')
            references[ref] = name
            functions[name] = dict(name_ref=ref, startup_entries=function['count'], branches=selected)
    linked = linked_inventory(references, extract(binary, llvm/'llvm-readobj'))
    for function in functions.values():
        function['linked'] = linked['symbols'][function['name_ref']]
        function['measurement_status'] = ('startup only; no isolated behavior or independence credit'
                                          if function['linked']['counter_records'] else
                                          'no linked counter record; not measured zero or excluded')
    folds = named_folds(llvm, binary, work/'inventory.profdata',
                        [path for path, file in files.items() if file['llvm_file_records'] is not None],
                        path_equivalence=(f'{captured_root},{ROOT}' if captured_root is not None else None))
    starts = Counter(span[:3] for span in spans)
    sites = []
    for span, count in sorted(spans.items()):
        found = sorted(occurrences[span])
        require(len(found) <= count, 'function/file record count differs')
        names = folds[span[:3]] if starts[span[:3]] == 1 else []
        named = sorted(name for name in names if (str(ROOT/span[0]), name) in unused)
        require(len(named) == len(set(named)) and len(found)+len(named) <= count,
                'folded/file record attribution differs')
        sites.append(dict(path=span[0], span=list(span[1:]), llvm_file_records=count,
                          compiled_occurrences=found, named_folded_records=named,
                          unresolved_file_records=count-len(found)-len(named)))
    kinds = Counter(r['kind'] for f in files.values() for r in f['source_facts'])
    require(set(retained) <= set(files) and all(file['retained_compiler_input'] for file in files.values()
                                              if file['llvm_file_records'] is not None), 'compiler/source boundary differs')
    report = dict(schema='technitiumdns-rs.s03-refresh-inventory.v1', build=build,
                  collector_sha256=sha(Path(__file__)), parser_sha256=sha(parser), parser_source_sha256=parser_inputs,
                  helper_sha256={path: sha(ROOT/path) for path in
                                 ('tools/decision-coverage/s03_reconcile.py', 'tools/reference/s03_linked_counters.py',
                                  'tools/reference/s03_source_syntax.py', 'tools/reference/runtime_source.py')},
                  status='inventory only; current critical denominator and every new pair remain unaccepted',
                  review_status='pending independent source, tool, mapping and observer review',
                  occurrence_status='LLVM-export branch indices; multiple CFG records remain unresolved and uncredited',
                  release_critical_denominator=None, release_coverage_percent=None,
                  historical_pair_credit=0, new_pair_credit=0,
                  retained_compiler_inputs=retained, dep_info_sha256=sha(binary.with_suffix('.d')),
                  files=files, vendor_files=vendor, sites=sites, functions=functions,
                  linked_totals={k: linked[k] for k in ('profile_records', 'counters')},
                  totals=dict(source_files=len(files), source_facts=sum(kinds.values()), source_kinds=dict(kinds),
                              retained_compiler_inputs=len(retained),
                              emitted_project_files=sum(f['llvm_file_records'] is not None for f in files.values()),
                              llvm_file_records=spans.total(), spans=len(spans),
                              compiled_occurrences=sum(len(x['compiled_occurrences']) for x in sites),
                              named_folded_records=sum(len(x['named_folded_records']) for x in sites),
                              unresolved_file_records=sum(x['unresolved_file_records'] for x in sites),
                              branch_functions=len(functions),
                              ambiguous_mapping_functions=sum(len(f['linked']['mappings']) != 1 for f in functions.values()),
                              counterless_functions=sum(not f['linked']['counter_records'] for f in functions.values())))
    validate_runtime_source(build['runtime_source'], ROOT, commit)
    return report


if __name__ == '__main__':
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument('work', type=Path)
    args.add_argument('output', type=Path)
    args.add_argument('--relocated-artifact', action='store_true',
                      help='verify a downloaded CI artifact with its recorded checkout path')
    parsed = args.parse_args()
    require(not parsed.output.exists(), 'preserve an existing inventory')
    work = parsed.work.resolve()
    retain_parser_identity(work)
    report = collect(work, allow_relocated_artifact=parsed.relocated_artifact)
    encoded = json.dumps(report, separators=(',', ':'), sort_keys=True).encode()+b'\n'
    parsed.output.write_bytes(gzip.compress(encoded, compresslevel=6, mtime=0))
    print(json.dumps(report['totals'], sort_keys=True))
