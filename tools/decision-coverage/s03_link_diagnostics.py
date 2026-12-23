#!/usr/bin/env python3
"""Reproduce linker-retained coverage maps and inspect the pinned daemon ELF."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/reference'))

from s03_counter_inventory import ENTRY
from s03_daemon_loopback_policy import ROOT, llvm_tools, sha
from s03_link_diagnostics import FLAGS, FIXTURES, FUNCTIONS, INSTRUMENTATION, MODES, REVIEW, SCOPE, inputs, inspect, validate


def run(command, **kwargs):
    result = subprocess.run(command, cwd=ROOT, capture_output=True, **kwargs)
    if result.returncode:
        raise ValueError(f'{Path(command[0]).name} failed: {result.stderr.decode(errors="replace")}')
    return result


def counts(raw, binary, llvm, work, static):
    profile = work/'one.profdata'
    run([llvm/'llvm-profdata', 'merge', raw, '-o', profile])
    result = run([llvm/'llvm-cov', 'export', binary, f'-instr-profile={profile}', ROOT/FIXTURES/'library.rs'])
    if result.stderr:
        raise ValueError('unexpected linker-control coverage diagnostic')
    functions = [function for block in json.loads(result.stdout)['data'] for function in block['functions']]
    records = run([llvm/'llvm-profdata', 'show', '--all-functions', raw])
    if records.stderr:
        raise ValueError('unexpected linker-control raw profile diagnostic')
    found = {}
    for name, cfg, size, calls in ENTRY.findall(records.stdout):
        found.setdefault(name.decode(), []).append((cfg.decode(), int(size), int(calls)))
    identities, measured = {}, {}
    for name in FUNCTIONS:
        matched = [function for function in functions if function['name'].endswith(f'{len(name)}{name}')]
        if len(matched) != 1:
            raise ValueError('linker-control function mapping is ambiguous')
        function, = matched
        branches = [(index, branch) for index, branch in enumerate(function['branches'])
                    if Path(function['filenames'][branch[6]]).resolve() == (ROOT/FIXTURES/'library.rs').resolve()]
        if len(branches) != 1:
            raise ValueError('linker-control helper does not have one source branch')
        index, branch = branches[0]
        symbol = function['name']
        identities[name] = dict(symbol=symbol, branch_index=index, span=branch[:4])
        row = static['functions'][symbol]
        if bool(row['counter_blocks']) != (symbol in found):
            raise ValueError('linker-control raw and linked record presence differ')
        if symbol in found:
            entries = found[symbol]
            if len(entries) != len(row['counter_blocks']):
                raise ValueError('linker-control raw record multiplicity differs')
            calls = sum(calls for _, _, calls in entries)
            if (calls != function['count'] or any(cfg not in row['coverage_cfgs'] for cfg, _, _ in entries)
                    or [size for _, size, _ in entries] != [size for _, size in row['counter_blocks']]):
                raise ValueError('linker-control raw counter identity differs')
            measured[name] = [*branch[4:6], calls]
        else:
            if function['count'] or any(branch[4:6]):
                raise ValueError('counterless linker-control mapping has nonzero coverage output')
            measured[name] = None
    return identities, measured


def collect(directory, daemon, replay):
    base = json.loads((ROOT/'evidence/s03/current/map.json').read_bytes())
    release = json.loads((ROOT/'evidence/s03/current/release-inventory.json').read_bytes())
    llvm = llvm_tools()
    compiler = run(['rustc', '+nightly-2026-11-09', '-vV']).stdout.decode()
    stable = run(['rustc', '+1.99.1', '-vV']).stdout.decode()
    if compiler != base['compiler'] or sha(daemon) != base['binary_sha256']:
        raise ValueError('link diagnostic compiler or daemon differs')
    identity = dict(inputs=inputs(ROOT), compiler=compiler, stable_compiler=stable,
                    flags=FLAGS, instrumentation=INSTRUMENTATION,
                    llvm_readobj_sha256=sha(llvm/'llvm-readobj'), llvm_cov_sha256=sha(llvm/'llvm-cov'),
                    llvm_profdata_sha256=sha(llvm/'llvm-profdata'))
    if not replay:
        directory.mkdir(parents=True, exist_ok=False)
        for label, toolchain, flags in (('instrumented', 'nightly-2026-11-09', INSTRUMENTATION),
                                       ('ordinary', '1.99.1', [])):
            archive = directory/('lib'+label+'.rlib')
            run(['rustc', '+'+toolchain, *FLAGS, *flags, '--crate-name=coverage_link_probe',
                 '--crate-type=rlib', ROOT/FIXTURES/'library.rs', '-o', archive])
            for mode, cfg in MODES.items():
                result = run(['rustc', '+'+toolchain, *FLAGS, *flags, *cfg,
                              '--crate-name=coverage_link_probe_app', ROOT/FIXTURES/'main.rs',
                              '--extern', 'coverage_link_probe='+str(archive),
                              '-Clink-arg=-Wl,--print-gc-sections', '-o', directory/(mode+'-'+label)])
                (directory/(mode+'-'+label+'-link.log')).write_bytes(result.stdout+result.stderr)
        (directory/'identity.json').write_text(json.dumps(identity))
    if identity != json.loads((directory/'identity.json').read_bytes()):
        raise ValueError('link-diagnostic capture inputs changed')
    report = dict(schema='technitiumdns-rs.s03-link-diagnostics.v1', **identity,
                  review_status=REVIEW, scope_status=SCOPE, release_denominator=None,
                  release_coverage_percent=None, controls={},
                  daemon=dict(binary_sha256=sha(daemon),
                              static=inspect(daemon, llvm/'llvm-readobj', release['functions'])))
    for mode, cfg in MODES.items():
        binary, ordinary = (directory/(mode+'-'+label) for label in ('instrumented', 'ordinary'))
        # Obtain identities from the function export, not the symbol table:
        # the inlined control intentionally has no machine-code symbol.
        first = directory/(mode+'-true-0.profraw')
        trials = [{}, {}]
        for trial, rows in enumerate(trials):
            for case in ('true', 'false'):
                raw, log = directory/f'{mode}-{case}-{trial}.profraw', directory/f'{mode}-{case}-{trial}.json'
                if not replay:
                    row = {}
                    for label, executable in (('ordinary', ordinary), ('outcome', binary)):
                        child = subprocess.run([executable, case], cwd=directory, capture_output=True,
                                               env=dict(os.environ, LC_ALL='C', LLVM_PROFILE_FILE=str(raw)))
                        if label == 'ordinary' and raw.exists():
                            raise ValueError('ordinary linker control created an instrumented profile')
                        row[label] = dict(exit=child.returncode, stdout=child.stdout.decode(), stderr=child.stderr.decode())
                    row['profile_sha256'] = sha(raw)
                    log.write_text(json.dumps(row))
                row = json.loads(log.read_bytes())
                if sha(raw) != row['profile_sha256']:
                    raise ValueError('link-diagnostic raw profile changed')
                rows[case] = row
        profile = directory/'first.profdata'
        run([llvm/'llvm-profdata', 'merge', first, '-o', profile])
        exported = json.loads(run([llvm/'llvm-cov', 'export', binary, f'-instr-profile={profile}',
                                   ROOT/FIXTURES/'library.rs']).stdout)
        names = [function['name'] for block in exported['data'] for function in block['functions']
                 if any(function['name'].endswith(f'{len(name)}{name}') for name in FUNCTIONS)]
        static = inspect(binary, llvm/'llvm-readobj', names)
        identities = None
        for trial, rows in enumerate(trials):
            for case, row in rows.items():
                actual, row['counts'] = counts(directory/f'{mode}-{case}-{trial}.profraw', binary, llvm, directory, static)
                if identities is not None and actual != identities:
                    raise ValueError('link-diagnostic function identities changed between profiles')
                identities = actual
        library = str(directory/'libinstrumented.rlib')
        removed = []
        for line in (directory/(mode+'-instrumented-link.log')).read_text().splitlines():
            if library in line and 'removing unused section' in line:
                removed.extend(re.findall(r'\):\(([^)]+)\)', line))
        report['controls'][mode] = dict(cfg=cfg, binary_sha256=sha(binary), ordinary_sha256=sha(ordinary),
                                        identities=identities, discarded_project_sections=sorted(set(removed)),
                                        static=dict(profile_records=static['profile_records'], counters=static['counters'],
                                                    functions={name: static['functions'][row['symbol']]
                                                               for name, row in identities.items()}), trials=trials)
    validate(ROOT, base, report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--daemon', type=Path, default=ROOT/'.reference/nightly/release/tdnsd')
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    data = collect(args.directory.resolve(), args.daemon.resolve(), args.replay)
    encoded = json.dumps(data, separators=(',', ':'))+'\n'
    target = args.directory/'link-diagnostics.json'
    if args.replay:
        if target.read_text() != encoded:
            raise ValueError('link-diagnostic replay differs')
    else:
        target.write_text(encoded)
    print('24 linker-control processes and the pinned daemon ELF verified; no coverage exclusions')
