#!/usr/bin/env python3
"""Replay isolated raw profiles against every exported shared-file slot."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
from hashlib import md5
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/reference'))

from s03_counter_inventory import ENTRY
from s03_daemon_loopback_policy import ROOT, llvm_tools, sha
from s03_matrix import branches
from s03_shared_measurements import SUPPLEMENTS, inputs, profile_cases, summary, validate
from verify_current_transport import GROUPS


def collect(binary, work):
    llvm = llvm_tools()
    read = lambda name: json.loads((work / (name + '.json')).read_bytes())
    base, shared, transport = (read(name) for name in ('map', 'shared-inventory', 'transport-extensions'))
    if sha(binary) != base['binary_sha256']:
        raise ValueError('S03 shared executable differs')
    reports = {name: read(name) for name in (*GROUPS, *SUPPLEMENTS)}
    pinned = inputs(ROOT, tuple(reports))
    for path, digest in pinned.items():
        if path.startswith('evidence/s03/current/') and sha(work / Path(path).name) != digest:
            raise ValueError('S03 shared source reports differ from committed inputs')
    cases = profile_cases(reports)
    symbols = {o['compiled_occurrence'] for site in shared['sites'] for o in site['occurrences']}
    names = {name.encode(): md5(name.encode(), usedforsecurity=False).digest()[:8].hex() for name in symbols}
    paths = [path for group in reports for path in sorted((work / group).rglob('*'))
             if path.suffix in ('.profraw', '.gz')]

    def observe(path):
        with tempfile.TemporaryDirectory(dir=work) as folder:
            raw = path
            if path.suffix == '.gz':
                raw = Path(folder) / 'daemon.profraw'
                raw.write_bytes(gzip.decompress(path.read_bytes()))
            digest = sha(raw)
            if digest not in cases:
                raise ValueError(f'unexpected shared profile: {path.name}')
            counts = branches(raw, binary, llvm, shared['sites'])
            result = subprocess.run([llvm / 'llvm-profdata', 'show', '--all-functions', raw],
                                    capture_output=True, check=True)
            if result.stderr:
                raise ValueError('unexpected shared profile diagnostics')
            found, entries = {}, {}
            for name, cfg, size, calls in ENTRY.findall(result.stdout):
                if name in names:
                    ref = names[name]
                    record = found.setdefault(ref, [cfg.decode(), int(size), 0])
                    if record[:2] != [cfg.decode(), int(size)] or int(size) < 1:
                        raise ValueError('inconsistent shared raw profile record')
                    record[2] += 1
                    entries[name.decode()] = entries.get(name.decode(), 0) + int(calls)
            for i, site in enumerate(shared['sites']):
                for j, occurrence in enumerate(site['occurrences']):
                    if counts.get(f'{i}.{j}', [0, 0, 0])[2] != entries.get(occurrence['compiled_occurrence'], 0):
                        raise ValueError('shared raw function entry count differs')
            return digest, counts, {ref: found.get(ref) for ref in names.values()}

    profiles, records = {}, None
    with ThreadPoolExecutor(3) as pool:
        for digest, counts, found in pool.map(observe, paths):
            if digest in profiles or (records is not None and records != found):
                raise ValueError('shared profile reused or raw symbol layout changed')
            records = found
            profiles[digest] = counts
            if len(profiles) % 100 == 0:
                print(f'Replayed {len(profiles)} of {len(cases)} isolated profiles', flush=True)
    report = dict(schema='technitiumdns-rs.s03-shared-measurements.v1',
                  review_status='pending independent review', pair_status='no condition-pair credit',
                  binary_sha256=sha(binary), inputs=pinned,
                  llvm_cov_sha256=sha(llvm / 'llvm-cov'), llvm_profdata_sha256=sha(llvm / 'llvm-profdata'),
                  records=dict(sorted(records.items())), profiles=dict(sorted(profiles.items())))
    report['totals'] = summary(shared, profiles)
    validate(ROOT, base, shared, transport, reports, report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    report = collect(args.binary.resolve(), args.directory.resolve())
    data = json.dumps(report, separators=(',', ':')) + '\n'
    target = args.directory / 'shared-measurements.json'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('S03 shared measurement replay differs')
    else:
        target.write_text(data)
    print(report['totals'])
