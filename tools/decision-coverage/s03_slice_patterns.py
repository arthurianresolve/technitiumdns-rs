#!/usr/bin/env python3
"""Demonstrate indistinguishable slice-pattern failures and separate guard counts."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'tools/reference'))

from s03_counter_inventory import ENTRY
from s03_daemon_loopback_policy import ROOT, llvm_tools, sha
from s03_slice_patterns import (
    EMIT, EXPECTED, FLAGS, INSTRUMENTATION, REVIEW, SCOPE, SITES, SOURCE, inputs, ir_structure, validate,
)


CRATE = 'tdns_slice_shape_probe'


def run(command, **kwargs):
    result = subprocess.run(command, cwd=ROOT, capture_output=True, check=True, **kwargs)
    if result.stderr:
        raise ValueError(f'{Path(command[0]).name} produced unexpected diagnostics')
    return result


def export(raw, binary, llvm, work):
    profile = work/'one.profdata'
    run([llvm/'llvm-profdata', 'merge', raw, '-o', profile])
    result = run([llvm/'llvm-cov', 'export', binary, f'-instr-profile={profile}', ROOT/SOURCE])
    functions = [function for block in json.loads(result.stdout)['data'] for function in block['functions']]
    raw_records = run([llvm/'llvm-profdata', 'show', '--all-functions', raw])
    raw_by_name = {}
    for name, cfg, size, calls in ENTRY.findall(raw_records.stdout):
        raw_by_name.setdefault(name.decode(), []).append((cfg.decode(), int(size), int(calls)))
    selected, records = {}, {}
    for name in ('pattern_shape', 'explicit_shape'):
        matched = [function for function in functions if function['name'].endswith(f'{len(name)}{name}')]
        if len(matched) != 1:
            raise ValueError('slice observer compiled function is ambiguous')
        function, = matched
        entries = raw_by_name.get(function['name'], [])
        if len(entries) != 1 or entries[0][2] != function['count']:
            raise ValueError('slice observer raw entry count or multiplicity differs')
        cfg, size, _ = entries[0]
        records[name] = dict(symbol=function['name'], cfg=f'0x{int(cfg, 16):016x}', counters=size)
        branches = [(index, branch) for index, branch in enumerate(function['branches'])
                    if Path(function['filenames'][branch[6]]).resolve() == (ROOT/SOURCE).resolve()]
        if len(branches) != (1 if name == 'pattern_shape' else 2):
            raise ValueError('slice observer aggregate or explicit branch set differs')
        selected[name] = function, dict(branches)
    sites, counts = {}, {}
    for label, (name, index, _) in SITES.items():
        function, branches = selected[name]
        branch = branches[index]
        if branch[8] != 4:
            raise ValueError('slice observer source record is not a condition branch')
        sites[label] = dict(symbol=function['name'], branch_index=index, span=branch[:4])
        counts[label] = [*branch[4:6], function['count']]
    return sites, counts, records


def collect(work, replay):
    base = json.loads((ROOT/'evidence/s03/current/map.json').read_bytes())
    llvm = llvm_tools()
    identity = dict(inputs=inputs(ROOT), compiler=run(['rustc', '+nightly-2026-11-09', '-vV']).stdout.decode(),
                    stable_compiler=run(['rustc', '+1.99.1', '-vV']).stdout.decode(),
                    flags=FLAGS, instrumentation=INSTRUMENTATION, nightly_emit=EMIT,
                    llvm_cov_sha256=sha(llvm/'llvm-cov'), llvm_profdata_sha256=sha(llvm/'llvm-profdata'))
    if identity['compiler'] != base['compiler']:
        raise ValueError('slice observer compiler differs from the daemon')
    binary, ordinary = (work/label/CRATE for label in ('instrumented', 'ordinary'))
    if not replay:
        work.mkdir(parents=True, exist_ok=False)
        for toolchain, label, flags in (('nightly-2026-11-09', 'instrumented', [*INSTRUMENTATION, *EMIT]),
                                       ('1.99.1', 'ordinary', [])):
            run(['rustc', '+'+toolchain, '--crate-name='+CRATE, *FLAGS, *flags,
                 ROOT/SOURCE, '--out-dir', work/label])
        (work/'identity.json').write_text(json.dumps(identity))
    if identity != json.loads((work/'identity.json').read_bytes()):
        raise ValueError('slice observer capture inputs changed')
    report = dict(schema='technitiumdns-rs.s03-slice-enum-observer.v1', **identity,
                  binary_sha256=sha(binary), ordinary_sha256=sha(ordinary),
                  daemon_binary_sha256=base['binary_sha256'], review_status=REVIEW, scope_status=SCOPE,
                  release_denominator=None, release_coverage_percent=None,
                  daemon_implicit_conditions=None, daemon_coverage_credit=None,
                  sites=None, records=None, trials=[{}, {}])
    for trial, rows in enumerate(report['trials']):
        for case in EXPECTED:
            raw, log = work/f'{case}-{trial}.profraw', work/f'{case}-{trial}.json'
            if not replay:
                outcomes = {}
                for label, executable in (('ordinary', ordinary), ('outcome', binary)):
                    child = subprocess.run([executable, case], cwd=work, capture_output=True,
                                           env=dict(os.environ, LC_ALL='C', LLVM_PROFILE_FILE=str(raw)))
                    if label == 'ordinary' and raw.exists():
                        raise ValueError('ordinary slice observer unexpectedly produced a profile')
                    outcomes[label] = dict(exit=child.returncode, stdout=child.stdout.decode(), stderr=child.stderr.decode())
                outcomes['profile_sha256'] = sha(raw)
                log.write_text(json.dumps(outcomes))
            row = json.loads(log.read_bytes())
            if sha(raw) != row['profile_sha256']:
                raise ValueError('slice observer raw profile changed')
            sites, row['counts'], records = export(raw, binary, llvm, work)
            if report['sites'] is not None and (report['sites'] != sites or report['records'] != records):
                raise ValueError('slice observer source or raw identity differs across profiles')
            report['sites'], report['records'] = sites, records
            rows[case] = row
    symbol = report['records']['pattern_shape']['symbol']
    ir = [(path, path.read_text()) for path in (work/'instrumented').glob('*.ll')]
    matches = [(path, text) for path, text in ir if any(line.startswith('define ') and f'@{symbol}(' in line
                                                       for line in text.splitlines())]
    if len(matches) != 1:
        raise ValueError('slice observer IR module is missing or ambiguous')
    path, text = matches[0]
    report['pattern_ir'] = dict(symbol=symbol, module=path.name, sha256=sha(path), structure=ir_structure(text, symbol))
    validate(ROOT, base, report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    report = collect(args.directory.resolve(), args.replay)
    encoded = json.dumps(report, separators=(',', ':'))+'\n'
    target = args.directory/'slice-patterns.json'
    if args.replay:
        if target.read_text() != encoded:
            raise ValueError('slice observer raw replay differs')
    else:
        target.write_text(encoded)
    print('20 slice/enum observer-control processes verified; no daemon coverage credit')
