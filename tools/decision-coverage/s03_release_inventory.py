#!/usr/bin/env python3
"""Reconcile every crates/ LLVM file record without replacing prior S03 maps."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/reference'))

from runtime_source import objects
from s03_daemon_loopback_policy import ROOT, llvm_tools, run, sha
from s03_linked_counters import extract, reconcile, selected
from s03_reconcile import named_folds
from s03_release_inventory import FILE_TABLE, MAPS, file_census, inputs, mapping_digest, totals, validate


def collect(binary, work):
    read = lambda name: json.loads((work / (name + '.json')).read_bytes())
    maps = [read(name) for name in MAPS]
    base, transport, shared = maps
    audit, linked = read('scopes'), read('linked')
    llvm = llvm_tools()
    if sha(binary) != base['binary_sha256'] or sha(llvm / 'llvm-cov') != base['llvm_cov_sha256']:
        raise ValueError('S03 release executable or LLVM changed')
    pinned = inputs(ROOT)
    for path, digest in pinned.items():
        if path.startswith('evidence/s03/current/') and path != FILE_TABLE:
            if sha(work / Path(path).name) != digest:
                raise ValueError('S03 release prior report differs from committed input')
    census = file_census(ROOT, base['commit'])
    profile = work / 'inventory.profdata'
    # Directory selection discovers new emitted source files, including
    # files with zero exported branches. Vendor ownership remains open.
    export, = json.loads(run(llvm / 'llvm-cov', 'export', binary, f'-instr-profile={profile}',
                            ROOT / 'crates', ROOT / 'vendor'))['data']
    files, vendor = {}, {}
    for file in export['files']:
        path = str(Path(file['filename']).relative_to(ROOT))
        if path in files or path in vendor or any(len(branch) != 9 or branch[-1] != 4 for branch in file['branches']):
            raise ValueError('S03 release duplicate file or unsupported branch kind')
        if census.get(path) != len(file['branches']):
            raise ValueError('S03 release file census differs from fresh LLVM export')
        if path.startswith('crates/'):
            spans = Counter(tuple(branch[:4]) for branch in file['branches'])
            files[path] = [[*span, count] for span, count in sorted(spans.items())]
        elif path.startswith('vendor/'):
            vendor[path] = len(file['branches'])
        else:
            raise ValueError('S03 release source boundary differs')
    expected = {path for path, count in census.items() if count is not None}
    if files.keys() | vendor.keys() != expected:
        raise ValueError('S03 release fresh emitted file set differs')
    paths = sorted(files.keys() - audit['source_sha256'].keys())
    folds = named_folds(llvm, binary, profile, paths)
    functions, unused, function_records = defaultdict(list), set(), {}
    for function in export['functions']:
        symbol = function['name']
        if not function['count'] and not function['branches']:
            unused.update((path, symbol) for path in function['filenames'])
        project = []
        for index, branch in enumerate(function['branches']):
            path = function['filenames'][branch[6]]
            functions[path, *branch[:4]].append((symbol, index))
            if path.startswith(str(ROOT / 'crates') + '/'):
                project.append([index, str(Path(path).relative_to(ROOT)), *branch[:4]])
        if project:
            if symbol in function_records:
                raise ValueError('S03 release ambiguous exported function')
            function_records[symbol] = dict(exported_branch_records=len(function['branches']),
                                            project_branch_records=len(project), mapping_sha256=mapping_digest(project))
    sites = []
    for path in paths:
        starts = Counter((span[0], span[1]) for span in files[path])
        for line, col, end, stop, count in files[path]:
            occurrences = functions[str(ROOT / path), line, col, end, stop]
            names = sorted(folds[path, line, col]) if starts[line, col] == 1 else []
            if len(occurrences) + len(names) != count or any((str(ROOT / path), name) not in unused for name in names):
                raise ValueError('S03 release file/function/fold reconciliation failed')
            sites.append(dict(path=path, line=line, column=col, end_line=end, end_column=stop, file_records=count,
                              occurrences=[dict(compiled_occurrence=name, branch_index=index, end_line=end, end_column=stop)
                                           for name, index in sorted(occurrences)], folded=names))
    combined = dict(sites=[site for mapping in maps for site in mapping['sites']] + sites)
    report = dict(schema='technitiumdns-rs.s03-release-inventory.v1', review_status='pending independent review',
                  measurement_status='inventory only; no per-case measurements or pair credit',
                  classification_status='added source responsibilities and source-only decisions remain open',
                  vendor_status='project-owned patch boundary review pending',
                  release_critical_denominator=None, release_coverage_percent=None,
                  source_commit=base['commit'], source_snapshot=dict(schema=1, objects=objects(ROOT, base['commit'])),
                  binary_sha256=sha(binary), llvm_cov_sha256=sha(llvm / 'llvm-cov'),
                  llvm_readobj_sha256=sha(llvm / 'llvm-readobj'), profile_sha256=sha(profile), inputs=pinned,
                  files=dict(sorted(files.items())), vendor_files=dict(sorted(vendor.items())), sites=sites,
                  functions=dict(sorted(function_records.items())),
                  linked=reconcile(selected(combined), extract(binary, llvm / 'llvm-readobj')))
    report['totals'] = totals(census, maps, report)
    validate(ROOT, base, audit, maps, linked, report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    result = collect(args.binary.resolve(), args.directory.resolve())
    data = json.dumps(result, indent=2) + '\n'
    target = args.directory / 'release-inventory.json'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('S03 release inventory replay differs')
    else:
        target.write_text(data)
    print(result['totals'])
