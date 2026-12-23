#!/usr/bin/env python3
"""Inventory every shared-file span outside the selected S03 source ranges."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/reference'))

from s03_daemon_loopback_policy import ROOT, llvm_tools, run, sha
from s03_reconcile import named_folds
from s03_linked_counters import extract, reconcile, selected
from s03_shared_review import disposition, engine_markers, inputs, source_review, totals, validate


def collect(binary, work):
    llvm = llvm_tools()
    read = lambda name: json.loads((work / (name + '.json')).read_bytes())
    audit, base, transport, linked = (read(name) for name in ('scopes', 'map', 'transport-extensions', 'linked'))
    if sha(binary) != base['binary_sha256'] or sha(llvm / 'llvm-cov') != audit['llvm_cov_sha256']:
        raise ValueError('shared inventory executable differs')
    paths = sorted(p for p in audit['outside_ranges'] if not p.startswith('crates/tdns-transport/'))
    profile = work / 'inventory.profdata'
    folds = named_folds(llvm, binary, profile, paths)
    export, = json.loads(run(llvm / 'llvm-cov', 'export', binary, f'-instr-profile={profile}',
                             *(ROOT / path for path in paths)))['data']
    functions, unused = defaultdict(list), set()
    for function in export['functions']:
        symbol = function['name']
        if not function['count'] and not function['branches']:
            unused.update((path, symbol) for path in function['filenames'])
        for index, branch in enumerate(function['branches']):
            path = function['filenames'][branch[6]]
            functions[path, *branch[:4]].append((symbol, index))
    review = source_review(ROOT, audit)
    sites = []
    for path in paths:
        starts = Counter(tuple(span[:2]) for span in audit['outside_ranges'][path])
        for line, col, end, stop, count in audit['outside_ranges'][path]:
            occurrences = functions[str(ROOT / path), line, col, end, stop]
            names = sorted(folds[path, line, col]) if starts[line, col] == 1 else []
            if any((str(ROOT / path), name) not in unused for name in names):
                raise ValueError('shared fold has no unused function attribution')
            residual = count - len(occurrences) - len(names)
            if residual < 0:
                raise ValueError(f'{path}:{line}:{col} has more attributed records than its file export')
            sites.append(dict(path=path, line=line, column=col, end_line=end, end_column=stop, file_records=count,
                              occurrences=[dict(compiled_occurrence=name, branch_index=index, end_line=end, end_column=stop)
                                           for name, index in sorted(occurrences)], folded=names,
                              unattributed_file_records=residual, source_review=disposition(review, path, line, col)))
    report = dict(schema='technitiumdns-rs.s03-shared-inventory.v1', review_status='pending independent review',
                  measurement_status='not replayed; no coverage credit', binary_sha256=base['binary_sha256'],
                  scopes_sha256=sha(work / 'scopes.json'), inputs=inputs(ROOT), source_sha256={p: sha(ROOT / p) for p in paths},
                  sites=sites, engine_source_review=engine_markers(ROOT),
                  linked=reconcile(selected(dict(sites=sites)), extract(binary, llvm / 'llvm-readobj')))
    report['totals'] = totals(report)
    validate(ROOT, base, audit, transport, linked, report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    result = collect(args.binary.resolve(), args.directory.resolve())
    data = json.dumps(result, indent=2) + '\n'
    target = args.directory / 'shared-inventory.json'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('shared inventory replay differs')
    else:
        target.write_text(data)
    print(result['totals'])
