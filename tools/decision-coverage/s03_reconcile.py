#!/usr/bin/env python3
"""Compare the LLVM file, function and named branch views for the same daemon."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import tempfile

import s03_release_occurrences as original
from s03_daemon_loopback_policy import llvm_tools

ROOT = original.ROOT
BASE = ROOT / 'evidence/s03/release-occurrences-8c8778e.json'
REPORT = ROOT / 'evidence/s03/release-reconciliation.json'


def named_folds(llvm, binary, profile, paths, *, path_equivalence=None):
    folded = defaultdict(list)
    for path in sorted(paths):
        # A file-only show merges instantiations and hides folded branches.
        command = [llvm / 'llvm-cov', 'show', binary, f'-instr-profile={profile}',
                   '-show-branches=count', '-name-regex=tdns']
        if path_equivalence is not None:
            command.append(f'--path-equivalence={path_equivalence}')
        view = original.run(*command, ROOT / path)
        symbol = None
        for line in view.splitlines():
            if line.startswith('_R') and line.endswith(':'):
                symbol = line[:-1]
            match = re.fullmatch(r'\s*\|\s+Branch \((\d+):(\d+)\): \[Folded - Ignored\]', line)
            if match:
                if not symbol:
                    raise ValueError(f'no named function for {line}')
                folded[path, *map(int, match.groups())].append(symbol)
    return folded


def collect(binary, udp, recursion):
    base = json.loads(BASE.read_text())
    if (original.sha(binary) != base['binary_sha256']
            or original.run('git', 'rev-parse', 'HEAD:crates').strip() != base['crate_tree']):
        raise ValueError('release identity changed')
    llvm = llvm_tools()
    paths = sorted({site['path'] for site in base['sites']})
    profiles = original.input_profiles(udp, recursion)
    rows = []
    exports = []
    with tempfile.TemporaryDirectory() as work:
        profile = Path(work) / 'one.profdata'
        for i, (label, raw, digest) in enumerate(profiles):
            if base['profile_inputs'][i] != {'label': label, 'sha256': digest}:
                raise ValueError('profile identity differs')
            original.run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
            if i == 0:
                folded = named_folds(llvm, binary, profile, paths)
            export = original.run(llvm / 'llvm-cov', 'export', binary,
                                  f'-instr-profile={profile}', *(ROOT / path for path in paths))
            exports.append(hashlib.sha256(export.encode()).hexdigest())
            data = json.loads(export)['data'][0]
            files = defaultdict(Counter)
            functions = defaultdict(dict)
            unused = set()
            for file in data['files']:
                path = str(Path(file['filename']).relative_to(ROOT))
                for branch in file['branches']:
                    files[path, *branch[:2]][tuple(branch[2:])] += 1
            for function in data['functions']:
                symbol = function['name']
                if not function['count'] and not function['branches']:
                    unused.update((path, symbol) for path in function['filenames'])
                for index, branch in enumerate(function['branches']):
                    filename = function['filenames'][branch[6]]
                    if not filename.startswith(str(ROOT) + '/'):
                        continue
                    key = (str(Path(filename).relative_to(ROOT)), *branch[:2])
                    functions[key][symbol, index] = (tuple(branch[2:]), function['count'])
            for site in base['sites']:
                key = site['path'], site['line'], site['column']
                residual = files[key].copy()
                if len(functions[key]) != len(site['occurrences']):
                    raise ValueError(f'{key}: changed function inventory')
                for item in site['occurrences']:
                    slot = item['compiled_occurrence'], item['branch_index']
                    branch, count = functions[key][slot]
                    if (list(branch[:2]) != [item['end_line'], item['end_column']]
                            or [*branch[2:4], count] != item['counts'][i] or not residual[branch]):
                        raise ValueError(f'{key}: file/function mismatch')
                    residual[branch] -= 1
                names = folded[key]
                if not names and not residual.total():
                    continue
                if len(names) != 1 or residual.total() != 1:
                    raise ValueError(f'{key}: ambiguous extra records {names} {residual}')
                extra, = residual.elements()
                if ((str(ROOT / key[0]), names[0]) not in unused
                        or extra[2:] != (0, 0, 0, 0, 4)
                        or any(extra[:2] != (o['end_line'], o['end_column'])
                               for o in site['occurrences'])):
                    raise ValueError(f'{key}: unexplained file branch')
                row = dict(path=key[0], line=key[1], column=key[2],
                           folded_symbol=names[0], file_branch=[*key[1:], *extra],
                           llvm_show='Folded - Ignored')
                if i == 0:
                    rows.append(row)
                elif row not in rows:
                    raise ValueError(f'{key}: folded mapping changed')
    return dict(schema='technitiumdns-rs.s03-release-reconciliation.v1',
                binary_sha256=base['binary_sha256'], crate_tree=base['crate_tree'],
                occurrence_sha256=original.sha(BASE), collector_sha256=original.sha(Path(__file__)),
                llvm_cov_sha256=original.sha(llvm / 'llvm-cov'), export_sha256=exports,
                folded=rows, matched_function_records=base['compiled_branch_records'],
                unresolved_file_records=base['file_branch_records'] - base['compiled_branch_records'] - len(rows))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=original.BINARY)
    parser.add_argument('--udp-run', type=Path, required=True)
    parser.add_argument('--recursion-run', type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = collect(args.binary.resolve(), args.udp_run.resolve(), args.recursion_run.resolve())
    if args.write:
        REPORT.write_text(json.dumps(result, indent=2) + '\n')
    elif json.loads(REPORT.read_text()) != result:
        raise ValueError('reconciliation replay differs')
    print(len(result['folded']), 'folded records,', result['unresolved_file_records'], 'unresolved')
