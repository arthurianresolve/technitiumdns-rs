#!/usr/bin/env python3
"""Replay every isolated daemon profile at the other transport source spans."""

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
from pathlib import Path
import tempfile

import s03_matrix as matrix
from s03_daemon_loopback_policy import ROOT, llvm_tools, run, sha
from s03_reconcile import named_folds
from s03_linked_counters import extract, reconcile, selected
from verify_current_transport import GROUPS


def inventory(binary, work, llvm, audit):
    paths = sorted(audit['proposed_transport_owners'])
    profile = work / 'inventory.profdata'
    folds = named_folds(llvm, binary, profile, paths)
    data, = json.loads(run(llvm / 'llvm-cov', 'export', binary, f'-instr-profile={profile}',
                           *(ROOT / path for path in paths)))['data']
    unused = set()
    functions = defaultdict(list)
    for function in data['functions']:
        symbol = function['name']
        if not function['count'] and not function['branches']:
            unused.update((path, symbol) for path in function['filenames'])
        for index, branch in enumerate(function['branches']):
            path = function['filenames'][branch[6]]
            functions[path, *branch[:4]].append((symbol, index))
    sites = []
    for path in paths:
        for line, col, end, stop, count in audit['outside_ranges'][path]:
            instances = functions[str(ROOT / path), line, col, end, stop]
            names = folds[path, line, col]
            if not instances or len(instances) + len(names) != count:
                raise ValueError(f'{path}:{line}:{col} transport inventory differs')
            site = dict(path=path, line=line, column=col, occurrences=[
                dict(compiled_occurrence=name, branch_index=index, end_line=end, end_column=stop)
                for name, index in sorted(instances)])
            if names:
                name, = names
                if (str(ROOT / path), name) not in unused:
                    raise ValueError('unattributed folded transport branch')
                site['folded'] = name
            sites.append(site)
    return sites


def collect(binary, work):
    llvm = llvm_tools()
    audit = json.loads((work / 'scopes.json').read_bytes())
    if sha(binary) != audit['binary_sha256'] or sha(llvm / 'llvm-cov') != audit['llvm_cov_sha256']:
        raise ValueError('S03 extension executable differs')
    sites = inventory(binary, work, llvm, audit)
    linked = reconcile(selected(dict(sites=sites)), extract(binary, llvm / 'llvm-readobj'))
    paths = sorted(p for group in GROUPS for p in (work / group).rglob('*') if p.suffix in ('.gz', '.profraw'))
    expected = {row['profile_sha256'] for group in GROUPS
                for trial in json.loads((work / (group + '.json')).read_bytes())['trials']
                for row in trial.values()}

    def observe(path):
        with tempfile.TemporaryDirectory() as folder:
            raw = path
            if path.suffix == '.gz':
                raw = Path(folder) / 'daemon.profraw'
                raw.write_bytes(gzip.decompress(path.read_bytes()))
            digest = sha(raw)
            if digest not in expected:
                raise ValueError('unexpected transport profile')
            return digest, matrix.branches(raw, binary, llvm, sites)

    counts = {}
    with ThreadPoolExecutor(3) as pool:
        for digest, row in pool.map(observe, paths):
            if digest in counts:
                raise ValueError('duplicate transport profile')
            counts[digest] = row
    if counts.keys() != expected:
        raise ValueError('incomplete transport replay')
    return dict(binary_sha256=sha(binary), scopes_sha256=sha(work / 'scopes.json'),
                collector_sha256=sha(Path(__file__)), sites=sites, linked=linked,
                profiles=dict(sorted(counts.items())))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    directory = args.directory.resolve()
    data = json.dumps(collect(args.binary.resolve(), directory), separators=(',', ':')) + '\n'
    target = directory / 'transport-extensions.json'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('supplementary transport replay differs')
    else:
        target.write_text(data)
