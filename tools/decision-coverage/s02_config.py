#!/usr/bin/env python3
"""Measure isolated DC preflight operands against reference boundary fixtures."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from s03_daemon_loopback_policy import ROOT, run, sha, llvm_tools

sys.path.insert(0, str(ROOT / 'tools/reference'))
from check_config_header import compare


def collect():
    source = ROOT / 'tools/reference/config_header.rs'
    directory = ROOT / 'evidence/s02/config-header'
    fixtures, reference = directory / 'inputs.tsv', directory / 'reference.jsonl'
    locations = []
    for expression in ('&magic != b"DC"', '*version < 1', '*version > 7'):
        point, = [[n, line.index(expression) + 1] for n, line in enumerate(source.read_text().splitlines(), 1)
                  if expression in line]
        locations.append(point)
    llvm = llvm_tools()
    output = Path(tempfile.mkdtemp(dir=ROOT / '.reference', prefix='dc-probe.'))
    binary = output / 'config-header'
    run('rustc', '+nightly-2026-11-09', '--edition=2024', '-C', 'instrument-coverage',
        '-Z', 'coverage-options=condition', source, '-o', binary)
    cases = {}
    candidate = ''
    for line in fixtures.read_text().splitlines():
        case = line.split('\t')[0]
        raw, profile = (output / (case + suffix) for suffix in ('.profraw', '.profdata'))
        observed = subprocess.check_output([binary], text=True, input=line + '\n',
                                            env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)))
        candidate += observed
        run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
        data, = json.loads(run(llvm / 'llvm-cov', 'export', binary, f'-instr-profile={profile}', source))['data']
        function, = [f for f in data['functions'] if f['name'].endswith('7version') and f['count'] == 1]
        branches = [b for b in function['branches'] if b[:2] in locations and Path(function['filenames'][b[6]]) == source]
        if [b[:2] for b in branches] != locations:
            raise ValueError('DC mapping changed')
        cases[case] = dict(counts=[b[4:6] for b in branches], observed=observed.strip(), profile_sha256=sha(raw),
                           occurrence=function['name'], native_mcdc_records=len(function['mcdc_records']))
    compare(fixtures.read_text(), reference.read_text(), candidate)
    return dict(binary_sha256=sha(binary), compiler=run('rustc', '+nightly-2026-11-09', '-vV'),
                inputs={str(p.relative_to(ROOT)): sha(p) for p in (source, fixtures, reference, Path(__file__).resolve())},
                locations=locations, cases=cases, scope='Development preflight only. No daemon coverage credit.')


if __name__ == '__main__':
    print(json.dumps(collect(), indent=2))
