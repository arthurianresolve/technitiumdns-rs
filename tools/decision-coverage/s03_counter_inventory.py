#!/usr/bin/env python3
"""Check which LLVM coverage symbols actually carry counters in every raw profile."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile

from s03_daemon_loopback_policy import llvm_tools, sha

ENTRY = re.compile(rb'^  (_R[^\n]+):\n    Hash: (0x[0-9a-f]+)\n    Counters: (\d+)\n    Function count: (\d+)$', re.M)


def merge_leases(work):
    result = None
    for path in sorted((work / 'leases').glob('*/*/report.json')):
        part = json.loads(path.read_bytes())
        trials = part.pop('trials')
        if result is None:
            result = dict(**part, trials=[{}, {}])
        if part != {k: v for k, v in result.items() if k != 'trials'}:
            raise ValueError('lease inputs differ')
        for trial, rows in zip(result['trials'], trials, strict=True):
            if list(rows) != [path.parent.relative_to(work / 'leases').as_posix()]:
                raise ValueError('lease case misplaced')
            trial.update(rows)
    return result


def census(work, binary):
    base = json.loads((work / 'map.json').read_bytes())
    if base['binary_sha256'] != sha(binary):
        raise ValueError('release binary differs')
    selected = {}
    for i, site in enumerate(base['sites']):
        for j, slot in enumerate(site['occurrences']):
            selected.setdefault(slot['compiled_occurrence'].encode(), []).append(f'{i}.{j}')
    tool = llvm_tools() / 'llvm-profdata'
    cases = {}
    paths = []
    for group in ('matrix', 'streams', 'admission', 'listeners', 'upstreams', 'doq', 'extra',
                  'cold', 'pressure', 'sections', 'faults', 'leases', 'credit', 'edges'):
        report = json.loads((work / (group + '.json')).read_bytes())
        # Build, inventory and observer profiles can share the work root.
        # Only the measurement suites contribute to the census.
        paths.extend(p for p in (work / group).rglob('*') if p.suffix in ('.gz', '.profraw'))
        for trial in report['trials']:
            for row in trial.values():
                digest = row['profile_sha256']
                if digest in cases:
                    raise ValueError('reused profile')
                cases[digest] = row['counts']

    def inspect(path):
        with tempfile.TemporaryDirectory() as temp:
            if path.suffix == '.gz':
                raw = Path(temp) / 'case.profraw'
                raw.write_bytes(gzip.decompress(path.read_bytes()))
            else:
                raw = path
            digest = sha(raw)
            counts = cases[digest]
            data = subprocess.run([tool, 'show', '--all-functions', raw], check=True, capture_output=True)
            if data.stderr:
                raise ValueError('unexpected LLVM diagnostics')
            found, totals = {}, {}
            for name, cfg, size, calls in ENTRY.findall(data.stdout):
                if name in selected:
                    # LLVM merges records sharing a name and CFG hash. Keep the
                    # raw multiplicity and reject inconsistent counter layouts.
                    entry = found.setdefault(name, [cfg.decode(), int(size), 0])
                    if entry[:2] != [cfg.decode(), int(size)] or int(size) < 1:
                        raise ValueError('ambiguous counter record')
                    entry[2] += 1
                    totals[name] = totals.get(name, 0) + int(calls)
            for name, slots in selected.items():
                if any(counts.get(slot, [0, 0, 0])[2] != totals.get(name, 0) for slot in slots):
                    raise ValueError(f'{path.name} raw function entry count differs')
            return digest, found

    seen = set()
    common = None
    with ThreadPoolExecutor(3) as pool:
        for digest, found in pool.map(inspect, paths):
            if common is None:
                common = found
            if common != found or digest in seen:
                raise ValueError('different symbol sets or duplicate records')
            seen.add(digest)
    if cases.keys() != seen:
        raise ValueError('incomplete raw profile census')
    return dict(binary_sha256=sha(binary), map_sha256=sha(work / 'map.json'), llvm_profdata_sha256=sha(tool),
                collector_sha256=sha(Path(__file__)), profile_count=len(seen),
                profiles_sha256=sha256(''.join(sorted(seen)).encode()).hexdigest(),
                records=[dict(slots=slots, counters=common.get(name)) for name, slots in selected.items()])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    directory = args.directory.resolve()
    for name in ('leases', 'counters'):
        target = directory / (name + '.json')
        row = merge_leases(directory) if name == 'leases' else census(directory, args.binary.resolve())
        data = json.dumps(row, indent=2 if name == 'counters' else None) + '\n'
        if args.replay:
            if target.read_text() != data:
                raise ValueError(f'{name} replay differs')
        else:
            target.write_text(data)
