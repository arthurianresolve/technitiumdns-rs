#!/usr/bin/env python3
"""Demonstrate Option-pattern counter polarity on both declared compilers."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/reference'))

from s03_daemon_loopback_policy import ROOT, llvm_tools, sha
from s03_option_patterns import EXPECTED, FLAGS, FUNCTIONS, INSTRUMENTATION, SOURCE, inputs, validate


def run(command, **kwargs):
    return subprocess.run(command, cwd=ROOT, capture_output=True, check=True, **kwargs)


def export(raw, binary, llvm, work):
    profile = work / 'one.profdata'
    run([llvm / 'llvm-profdata', 'merge', raw, '-o', profile])
    result = run([llvm / 'llvm-cov', 'export', binary, f'-instr-profile={profile}', ROOT / SOURCE])
    if result.stderr:
        raise ValueError('unexpected Option observer diagnostic')
    functions = [function for block in json.loads(result.stdout)['data'] for function in block['functions']]
    result = {}
    for name in FUNCTIONS:
        matched = [function for function in functions if function['name'].endswith(f'{len(name)}{name}')]
        if len(matched) != 1:
            raise ValueError('Option observer compiled function is ambiguous')
        function, = matched
        branches = [(index, branch) for index, branch in enumerate(function['branches'])
                    if Path(function['filenames'][branch[6]]).resolve() == (ROOT / SOURCE).resolve()]
        if len(branches) != 1:
            raise ValueError('Option observer does not have one pattern branch')
        index, branch = branches[0]
        result[name] = dict(site=dict(symbol=function['name'], branch_index=index, span=branch[:4]),
                            counts=[*branch[4:6], function['count']])
    return result


def collect(work, replay):
    base = json.loads((ROOT / 'evidence/s03/current/map.json').read_bytes())
    llvm = llvm_tools()
    compiler = run(['rustc', '+nightly-2026-11-09', '-vV']).stdout.decode()
    stable = run(['rustc', '+1.99.1', '-vV']).stdout.decode()
    if compiler != base['compiler']:
        raise ValueError('Option observer compiler differs from daemon')
    binary, ordinary = work / 'instrumented', work / 'ordinary'
    identity = dict(inputs=inputs(ROOT), compiler=compiler, stable_compiler=stable,
                    flags=FLAGS, instrumentation=INSTRUMENTATION)
    if not replay:
        work.mkdir(parents=True, exist_ok=False)
        for toolchain, target, flags in (('nightly-2026-11-09', binary, INSTRUMENTATION),
                                         ('1.99.1', ordinary, [])):
            run(['rustc', '+'+toolchain, '--crate-name=tdns_pattern_probe', *FLAGS, *flags,
                 ROOT / SOURCE, '-o', target])
        (work / 'identity.json').write_text(json.dumps(identity))
    if identity != json.loads((work / 'identity.json').read_bytes()):
        raise ValueError('Option observer capture inputs changed')
    report = dict(schema='technitiumdns-rs.s03-option-pattern-observer.v1', **identity,
                  binary_sha256=sha(binary), ordinary_sha256=sha(ordinary),
                  llvm_cov_sha256=sha(llvm / 'llvm-cov'), llvm_profdata_sha256=sha(llvm / 'llvm-profdata'),
                  review_status='observed compiler behavior; independent qualification review pending',
                  scope_status='single Option::Some patterns only; no tuple, slice, guard or macro qualification',
                  release_coverage_percent=None, release_denominator=None, sites=None, trials=[{}, {}])
    for trial, rows in enumerate(report['trials']):
        for case in EXPECTED:
            raw, outcome = work / f'{case}-{trial}.profraw', work / f'{case}-{trial}.json'
            if not replay:
                outcomes = {}
                for label, executable in (('ordinary', ordinary), ('outcome', binary)):
                    child = subprocess.run([executable, case], cwd=work, capture_output=True,
                                           env=dict(os.environ, LC_ALL='C', LLVM_PROFILE_FILE=str(raw)))
                    if label == 'ordinary' and raw.exists():
                        raise ValueError('ordinary Option observer produced a profile')
                    outcomes[label] = dict(exit=child.returncode, stdout=child.stdout.decode(), stderr=child.stderr.decode())
                outcomes['profile_sha256'] = sha(raw)
                outcome.write_text(json.dumps(outcomes))
            row = json.loads(outcome.read_bytes())
            if sha(raw) != row['profile_sha256']:
                raise ValueError('Option observer raw profile changed')
            measured = export(raw, binary, llvm, work)
            sites = {name: value['site'] for name, value in measured.items()}
            if report['sites'] is not None and report['sites'] != sites:
                raise ValueError('Option observer mapping changed between profiles')
            report['sites'] = sites
            row['counts'] = {name: value['counts'] for name, value in measured.items()}
            rows[case] = row
    validate(ROOT, base, report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    report = collect(args.directory.resolve(), args.replay)
    data = json.dumps(report, separators=(',', ':')) + '\n'
    target = args.directory / 'option-patterns.json'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('Option observer replay differs')
    else:
        target.write_text(data)
    print('20 observer-control processes verified; no daemon coverage credit')
