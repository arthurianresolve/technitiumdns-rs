#!/usr/bin/env python3
"""Attribute the compiled UDP destination selection singletons to socket cases."""

import argparse
import copy
import json
import os
from pathlib import Path
import tempfile

from s03_recursion import FLAGS, ROOT, TOOLCHAIN, environment, json_lines, run, sha


SOURCE = ROOT / 'crates/tdns-transport/src/udp_destination.rs'
TEST = ROOT / 'crates/tdns-transport/tests/ingress.rs'
CASES = (
    ('S03-UDP-DEST-SEL-001', 'ipv6_wildcard_udp_reply_preserves_destination', True),
    ('S03-UDP-DEST-SEL-002', 'udp_ingress_preserves_kernel_addresses_and_rejects_truncated_datagrams', False),
)
SITES = (
    ('Destination::new', 'if bound.ip().is_unspecified() {', 'Destination3new'),
    ('Destination::receive', 'if self.bound.ip().is_unspecified() {', 'Destination7receive'),
    ('Destination::send', 'let sent = if self.bound.ip().is_unspecified() {', 'Destination4send'),
)


def input_hashes():
    return {str(path.relative_to(ROOT)): sha(path) for path in (
        SOURCE, TEST, ROOT / 'Cargo.lock', Path(__file__).resolve(),
    )}


def site_lines():
    lines = SOURCE.read_text().splitlines()
    result = {}
    for symbol, expression, _ in SITES:
        found = [index for index, value in enumerate(lines, 1) if value.strip() == expression]
        if len(found) != 1:
            raise ValueError(f'{symbol}: source occurrence missing or ambiguous')
        result[symbol] = found[0]
    return result


def branch(report, symbol, line, marker, require_single):
    found = []
    for item in report['data']:
        for fn in item['functions']:
            if marker not in fn['name']:
                continue
            branches = [b for b in fn['branches'] if b[0] == line
                        and Path(fn['filenames'][b[6]]) == SOURCE]
            found.extend((fn, b) for b in branches)
    if len(found) != 1:
        raise ValueError(f'{symbol}: compiled source mapping missing or ambiguous')
    fn, mapped = found[0]
    true_count, false_count = mapped[4:6]
    if require_single and (fn['count'] != 1 or true_count + false_count != 1):
        raise ValueError(f'{symbol}: case does not isolate one evaluation')
    if not require_single and (true_count > 0) == (false_count > 0):
        raise ValueError(f'{symbol}: repeated evaluations have ambiguous outcomes')
    return {'compiled_occurrence': fn['name'], 'function_count': fn['count'],
            'true_count': true_count, 'false_count': false_count,
            'value': true_count > 0}


def application(log, test):
    if f'test {test} ... ok' not in log or '1 passed; 0 failed' not in log:
        raise ValueError('application assertion did not pass')


def pair(observations, symbol):
    if len(observations) != 2:
        raise ValueError(f'{symbol}: both cases required')
    first, second = observations
    a, b = (observation['sites'][symbol] for observation in observations)
    if (first['case'] == second['case'] or first['binary_sha256'] != second['binary_sha256']
            or first['profile_sha256'] == second['profile_sha256']
            or a['compiled_occurrence'] != b['compiled_occurrence']
            or a['value'] == b['value']):
        raise ValueError(f'{symbol}: ineligible independence pair')
    return {'id': f'S03-UDP-DEST.{symbol.split("::")[-1]}.C1',
            'cases': [first['case'], second['case']],
            'compiled_occurrence': a['compiled_occurrence'],
            'verdict': 'eligible singleton pair; independent review pending'}


def reject(label, action):
    try:
        action()
    except ValueError:
        return label
    raise ValueError(f'negative control passed unexpectedly: {label}')


def binary_identity(binary, claimed):
    if sha(binary) != claimed:
        raise ValueError('wrong measured binary')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target-dir', type=Path, help='reuse an instrumented Cargo target directory')
    args = parser.parse_args()
    (ROOT / '.reference').mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='s03-udp-destination.', dir=ROOT / '.reference'))
    print(f'UDP destination decision run directory {out}', flush=True)
    before = input_hashes()
    lines = site_lines()
    msrv = []
    for _, test, _ in CASES:
        msrv.append(run('cargo', '+1.99.1', 'test', '--locked', '--offline', '-p',
                        'tdns-transport', '--test', 'ingress', test, '--', '--exact'))
    (out / 'msrv.txt').write_text('\n'.join(msrv))
    identity, llvm, _ = environment()
    target = args.target_dir.resolve() if args.target_dir else out / 'target'
    env = dict(os.environ, RUSTFLAGS=FLAGS, CARGO_TARGET_DIR=str(target),
               LLVM_PROFILE_FILE=str(out / 'build-%m-%p.profraw'))
    build = run('cargo', f'+{TOOLCHAIN}', 'test', '--locked', '--offline', '-p',
                'tdns-transport', '--test', 'ingress', '--no-run', '--message-format=json', env=env)
    (out / 'build.jsonl').write_text(build)
    binary, = [Path(row['executable']) for row in json_lines(build)
               if row['reason'] == 'compiler-artifact' and row.get('executable')
               and row['target']['name'] == 'ingress']
    if before != input_hashes():
        raise ValueError('coverage source changed during collection')
    binary_hash = sha(binary)
    binary_identity(binary, binary_hash)
    observations = []
    for case, test, wildcard in CASES:
        raw, profile, exported, stdout = (out / f'{case}.{suffix}' for suffix in (
            'profraw', 'profdata', 'json', 'stdout',
        ))
        log = run(binary, '--exact', test, '--nocapture',
                  env=dict(env, LLVM_PROFILE_FILE=str(raw)))
        stdout.write_text(log)
        application(log, test)
        run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
        coverage = run(llvm / 'llvm-cov', 'export', binary,
                       f'-instr-profile={profile}', SOURCE)
        exported.write_text(coverage)
        report = json.loads(coverage)
        sites = {symbol: branch(report, symbol, lines[symbol], marker,
                                symbol != 'Destination::receive')
                 for symbol, _, marker in SITES}
        if {symbol: site['value'] for symbol, site in sites.items()} != {
                symbol: wildcard for symbol, _, _ in SITES}:
            raise ValueError(f'{case}: destination condition differs from bound socket')
        observations.append({'case': case, 'test': test, 'application': 'pass',
                             'binary_sha256': sha(binary), 'profile_sha256': sha(raw),
                             'stdout_sha256': sha(stdout), 'export_sha256': sha(exported),
                             'sites': sites})
    pairs = [pair(observations, symbol) for symbol in (
        'Destination::new', 'Destination::send',
    )]
    wrong_build = copy.deepcopy(observations)
    wrong_build[1]['binary_sha256'] = 'wrong'
    same_case = copy.deepcopy(observations)
    same_case[1]['case'] = same_case[0]['case']
    lost = json.loads((out / f'{CASES[0][0]}.json').read_text())
    wrong_map = copy.deepcopy(lost)
    for item in lost['data']:
        for fn in item['functions']:
            for mapped in fn['branches']:
                if mapped[0] == lines['Destination::new'] and 'Destination3new' in fn['name']:
                    mapped[4:6] = [0, 0]
    for item in wrong_map['data']:
        for fn in item['functions']:
            for mapped in fn['branches']:
                if mapped[0] == lines['Destination::new'] and 'Destination3new' in fn['name']:
                    mapped[0] += 1
    merged_profile = out / 'merged.profdata'
    run(llvm / 'llvm-profdata', 'merge', *(out / f'{case}.profraw' for case, _, _ in CASES),
        '-o', merged_profile)
    merged = json.loads(run(llvm / 'llvm-cov', 'export', binary,
                            f'-instr-profile={merged_profile}', SOURCE))
    controls = [
        reject('wrong binary', lambda: binary_identity(binary, 'wrong')),
        reject('wrong source map', lambda: branch(wrong_map, 'Destination::new',
                                                 lines['Destination::new'], 'Destination3new', True)),
        reject('merged profiles', lambda: branch(merged, 'Destination::new',
                                                 lines['Destination::new'], 'Destination3new', True)),
        reject('cross-build pair', lambda: pair(wrong_build, 'Destination::new')),
        reject('same case', lambda: pair(same_case, 'Destination::new')),
        reject('missing case', lambda: pair(observations[:1], 'Destination::new')),
        reject('lost event', lambda: branch(lost, 'Destination::new',
                                            lines['Destination::new'], 'Destination3new', True)),
        reject('failed application', lambda: application('1 passed; 1 failed', CASES[0][1])),
    ]
    record = {'commit': run('git', 'rev-parse', 'HEAD').strip(), 'build': identity,
              'profile': 'test, default features, Linux x86_64', 'inputs': before,
              'binary_sha256': binary_hash,
              'msrv_sha256': sha(out / 'msrv.txt'), 'source_lines': lines,
              'observations': observations, 'pairs': pairs,
              'blocked': [{'site': 'Destination::receive',
                           'reason': 'multiple receive evaluations per process lack invocation attribution'}],
              'controls_rejected': controls}
    (out / 'observations.json').write_text(json.dumps(record, indent=2) + '\n')
    print(out / 'observations.json')


if __name__ == '__main__':
    main()
