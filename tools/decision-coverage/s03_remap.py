#!/usr/bin/env python3
"""Bind a new release map to exact source spans and replay isolated S03 profiles."""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from difflib import SequenceMatcher
import gzip
import json
from pathlib import Path
import tempfile

from s03_daemon_loopback_policy import ROOT, llvm_tools, run, sha
from s03_reconcile import BASE, named_folds
from s03_recapture import SUITES
import s03_matrix as matrix

# Include the DoQ transport, resolver dispatch and CLI guards added since the
# original map. The original site numbers remain stable for the pair rules.
EXTENSIONS = {
    'crates/tdns-transport/src/doq_client.rs': ((77, 255),),
    'crates/tdns-resolver/src/lib.rs': ((1926, 1978),),
    'crates/tdnsd/src/main.rs': ((190, 190), (292, 292)),
}


def locations():
    base = json.loads(BASE.read_bytes())
    original = base['crate_tree']
    lines = {}
    relocated = {}
    selected = {}
    for site in base['sites']:
        path = site['path']
        if path not in lines:
            old = run('git', 'show', f'{original}:{path.removeprefix("crates/")}').splitlines()
            lines[path] = (ROOT / path).read_text().splitlines()
            relocated[path] = {i + n + 1: j + n + 1 for i, j, size in
                               SequenceMatcher(None, old, lines[path], autojunk=False).get_matching_blocks()
                               for n in range(size)}
        line = relocated[path][site['line']]
        if lines[path][line - 1].strip() != site['source_line']:
            raise ValueError(f'{path}:{line} requires manual classification')
        selected[path, line, site['column']] = site['scopes']
    if len(selected) != len(base['sites']):
        raise ValueError('ambiguous site relocation')
    return selected, lines


def remap(binary, work):
    selected, lines = locations()
    llvm = llvm_tools()
    paths = sorted(lines)
    profile = work / 'inventory.profdata'
    raw = work / 'inventory.profraw'
    import os
    import subprocess
    subprocess.run([binary, '--help'], check=True, stdout=subprocess.DEVNULL,
                   env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)))
    run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
    data, = json.loads(run(llvm / 'llvm-cov', 'export', binary, f'-instr-profile={profile}',
                           *(ROOT / path for path in paths)))['data']
    files = defaultdict(Counter)
    symbols = defaultdict(dict)
    unused = set()
    for file in data['files']:
        path = str(Path(file['filename']).relative_to(ROOT))
        for branch in file['branches']:
            files[path, *branch[:2]][tuple(branch[2:])] += 1
    for key in sorted(files):
        path, line, _ = key
        if any(start <= line <= end for start, end in EXTENSIONS.get(path, ())):
            selected.setdefault(key, ['S03-EGRESS'])
    for function in data['functions']:
        symbol = function['name']
        if not function['count'] and not function['branches']:
            unused.update((path, symbol) for path in function['filenames'])
        for index, branch in enumerate(function['branches']):
            path = Path(function['filenames'][branch[6]])
            if path.is_relative_to(ROOT):
                key = (str(path.relative_to(ROOT)), *branch[:2])
                if (symbol, index) in symbols[key]:
                    raise ValueError('duplicate LLVM slot')
                symbols[key][symbol, index] = tuple(branch[2:])
    folded = named_folds(llvm, binary, profile, paths)
    sites = []
    for key, scopes in selected.items():
        path, line, column = key
        residual = files[key].copy()
        site = dict(path=path, line=line, column=column, source_line=lines[path][line - 1].strip(),
                    scopes=scopes, branch_records=residual.total(), occurrences=[])
        for (symbol, index), branch in sorted(symbols[key].items()):
            if residual[branch] <= 0:
                raise ValueError(f'{key}: file and function branches differ')
            residual[branch] -= 1
            site['occurrences'].append(dict(compiled_occurrence=symbol, branch_index=index,
                                           end_line=branch[0], end_column=branch[1]))
        if not site['occurrences']:
            raise ValueError(f'{key}: no compiled instances')
        if residual.total() or folded[key]:
            name, = folded[key]
            extra, = residual.elements()
            if ((str(ROOT / path), name) not in unused or extra[2:] != (0, 0, 0, 0, 4)
                    or any(extra[:2] != (o['end_line'], o['end_column']) for o in site['occurrences'])):
                raise ValueError(f'{key}: unexplained branch record')
            site['folded'] = dict(symbol=name, branch=[line, column, *extra], llvm_show='Folded - Ignored')
        sites.append(site)
    return dict(commit=run('git', 'rev-parse', 'HEAD').strip(), crate_tree=run('git', 'rev-parse', 'HEAD:crates').strip(),
                lock_sha256=sha(ROOT / 'Cargo.lock'), binary_sha256=sha(binary),
                llvm_cov_sha256=sha(llvm / 'llvm-cov'), compiler=run('rustc', '+nightly-2026-11-09', '-vV'),
                collector_sha256=sha(Path(__file__)), baseline_sha256=sha(BASE),
                file_branch_records=sum(s['branch_records'] for s in sites),
                compiled_branch_records=sum(len(s['occurrences']) for s in sites), sites=sites)


def replay(binary, work, group, base, jobs):
    suite, expected, inputs = SUITES[group]
    directory = work / group
    report = json.loads((directory / 'observations.json').read_bytes())
    if (report['binary_sha256'] != sha(binary) or base['binary_sha256'] != sha(binary)
            or report['inputs'] != inputs(ROOT) or report['collector_sha256'] != sha(Path(__file__).with_name('s03_recapture.py'))):
        raise ValueError('capture identity differs')
    llvm = llvm_tools()

    def process(item):
        n, i, case = item
        row = report['trials'][n][case]
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / 'daemon.profraw'
            raw.write_bytes(gzip.decompress((directory / f'{n}-{i}.gz').read_bytes()))
            if sha(raw) != row['profile_sha256'] or row['outcome'] != expected(case):
                raise ValueError(f'{case} profile or application outcome differs')
            row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
            print(group, n, case, flush=True)

    tasks = [(n, i, case) for n in range(2) for i, case in enumerate(suite.CASES)]
    with ThreadPoolExecutor(jobs) as pool:
        list(pool.map(process, tasks))
    report['map_sha256'] = sha(work / 'map.json')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('work', type=Path)
    parser.add_argument('action', choices=['map', 'all', *SUITES])
    parser.add_argument('--jobs', type=int, default=3)
    args = parser.parse_args()
    binary, work = args.binary.resolve(), args.work.resolve()
    if args.action == 'map':
        base = remap(binary, work)
        (work / 'map.json').write_text(json.dumps(base, indent=2) + '\n')
        print(len(base['sites']), base['file_branch_records'], base['compiled_branch_records'])
    else:
        base = json.loads((work / 'map.json').read_bytes())
        for group in SUITES if args.action == 'all' else [args.action]:
            result = replay(binary, work, group, base, args.jobs)
            (work / f'{group}.json').write_text(json.dumps(result, separators=(',', ':')) + '\n')
