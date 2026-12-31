#!/usr/bin/env python3
"""Observe the current daemon's four admission-option conditions, never old copies."""
import argparse
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'tools/decision-coverage'), str(ROOT/'tools/reference')]
import s03_cli as cli
import s03_cli_cases as cases
from runtime_source import capture_runtime_source, same_runtime_source

from s03_cohort import INVENTORY, ORDINARY
SOURCE = 'crates/tdnsd/src/main.rs'
EXPRESSIONS = ['encrypted_connections_per_client.is_some()', 'encrypted_streams_per_client.is_some()',
               'encrypted_waiters_per_client.is_some()', '!encrypted_listener']
POLICY_ERROR = 'encrypted client limits require an encrypted DNS listener'
COMMON_ARGV = ['--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0']
CASES = {
    'base': dict(options=[], error=None, exit=0, trace=[False, False, False, None],
                 fixed_inputs=[False, False, False, True], outcome=False),
    'connection': dict(options=['--encrypted-connections-per-client', '1'], error=POLICY_ERROR,
                       exit=2, trace=[True, None, None, True], fixed_inputs=[True, False, False, True], outcome=True),
    'stream': dict(options=['--encrypted-streams-per-client', '1'], error=POLICY_ERROR,
                   exit=2, trace=[False, True, None, True], fixed_inputs=[False, True, False, True], outcome=True),
    'waiter': dict(options=['--encrypted-resolver-waiters-per-client', '1'], error=POLICY_ERROR,
                   exit=2, trace=[False, False, True, True], fixed_inputs=[False, False, True, True], outcome=True),
    'listener': dict(options=['--encrypted-connections-per-client', '1', '--dot-listen', '127.0.0.1:0',
                              '--tls-cert', 'missing-cert.pem', '--tls-key', 'missing-key.pem'],
                     error='missing TLS input', exit=1, trace=[True, None, None, False],
                     fixed_inputs=[True, False, False, False], outcome=False),
}
PAIRS = [('base', 'connection', 0), ('base', 'stream', 1), ('base', 'waiter', 2), ('connection', 'listener', 3)]


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def condition_spans(source):
    # Anchor the full decision, including grouping and short-circuit operators.
    first, second, third, last = EXPRESSIONS
    decision = (f'    if ({first}\n'
                f'        || {second}\n'
                f'        || {third})\n'
                f'        && {last}\n'
                '    {').encode()
    lines = source.splitlines()
    block = decision.splitlines()
    matches = [i for i, line in enumerate(lines) if line == block[0] and lines[i:i+len(block)] == block]
    require(len(matches) == 1, 'expected exactly one admission decision')
    spans = []
    for line, expression in enumerate(EXPRESSIONS, start=matches[0]+1):
        operand = expression.encode()
        column = lines[line-1].index(operand)+1
        spans.append((line, column, line, column+len(operand)))
    return spans


def condition_sites(inventory, source):
    spans = condition_spans(source)
    sites = {}
    for site in inventory['sites']:
        if site['path'] != SOURCE:
            continue
        span = tuple(site['span'])
        if span in spans:
            require(span not in sites, f'duplicate admission condition at {SOURCE} {span}')
            sites[span] = site
    for span in spans:
        require(span in sites, f'missing admission condition at {SOURCE} {span}')
        site = sites[span]
        require(len(site['compiled_occurrences']) == 1 and not site['named_folded_records'] and
                not site['unresolved_file_records'], 'primitive source/mapping differs')
    ordered = [sites[span] for span in spans]
    occurrences = [site['compiled_occurrences'][0] for site in ordered]
    require(len({name for name, _ in occurrences}) == 1, 'conditions belong to different compiled functions')
    require(len({index for _, index in occurrences}) == len(spans), 'duplicate admission branch index')
    return ordered


def expected_counts(trace):
    return [[0, 0] if value is None else [int(value), int(not value)] for value in trace]


def outcome(name, observed):
    definition = CASES[name]
    if name == 'listener':
        # File absence is the fixture contract. Component context in an I/O
        # diagnostic is outside the admission-option decision's specification.
        require(observed['exit'] == 1 and observed['readiness'] == [] and
                observed['stderr'].endswith('No such file or directory (os error 2)\n'),
                'configured-listener TLS fixture did not fail as prescribed')
    else:
        key = 's03-client-admission/'+name
        require(observed == cases.expected(key), 'CLI contract outcome differs')
    return definition['outcome']


def observe(binary, name, directory, raw):
    definition = CASES[name]
    key = 's03-client-admission/'+name
    cases.CASES[key] = cases.case(definition['options'], definition['error'], exit_code=definition['exit'])
    opened = []
    original = cli.subprocess.Popen
    def spawn(*args, **kwargs):
        process = original(*args, **kwargs)
        opened.append((process.pid, [str(value) for value in args[0][1:]]))
        return process
    cli.subprocess.Popen = spawn
    try:
        observed = cli.observe(binary, key, directory, raw)
    finally:
        cli.subprocess.Popen = original
    require(len(opened) == 1, 'CLI case did not execute exactly one daemon')
    pid, argv = opened[0]
    require(argv == COMMON_ARGV + definition['options'], 'actual daemon inputs differ from the declared case')
    return dict(pid=pid, argv=argv, application=observed, outcome=outcome(name, observed), case_verdict='pass')


def collect(work, instrumented, ordinary, build_root=ROOT):
    require([line.split(':')[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'use a private user/network namespace containing only lo')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    work.mkdir()
    inventory = json.loads(gzip.decompress((INVENTORY).read_bytes()))
    baseline = json.loads((ORDINARY).read_bytes())
    require(same_runtime_source(ROOT, baseline['source_commit'], inventory['build']['source_commit']),
            'ordinary source cohort differs')
    require(sha(instrumented) == inventory['build']['binary_sha256'] and sha(ordinary) == baseline['binary_sha256'],
            'executable identities differ')
    runtime = capture_runtime_source(ROOT, inventory['build']['source_commit'])
    require(capture_runtime_source(build_root, inventory['build']['source_commit']) == runtime,
            'instrumented checkout runtime differs')
    compiled_source = build_root / SOURCE
    require(compiled_source.read_bytes() == (ROOT / SOURCE).read_bytes(), 'instrumented CLI source differs')
    source = compiled_source.read_bytes()
    sites = condition_sites(inventory, source)
    spans = [site['span'] for site in sites]
    name = sites[0]['compiled_occurrences'][0][0]
    indices = [site['compiled_occurrences'][0][1] for site in sites]
    linked = inventory['functions'][name]['linked']
    require(len(linked['mappings']) == len(linked['counter_records']) == 1, 'condition function lacks unique linked attribution')
    llvm = Path(subprocess.check_output(['rustc', '+nightly-2026-11-09', '--print', 'sysroot'], text=True).strip())/'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    require(all(sha(llvm/tool) == digest for tool, digest in inventory['build']['llvm_sha256'].items()), 'LLVM changed')
    report = dict(schema=1, case='S03-CLIENT-FAIRNESS-001/cli', build_source_commit=inventory['build']['source_commit'],
                  runtime_source=runtime, inventory_sha256=sha(INVENTORY), ordinary_record_sha256=sha(ORDINARY),
                  binary_sha256=dict(instrumented=sha(instrumented), ordinary=sha(ordinary)),
                  collector_sha256=sha(Path(__file__)), helper_sha256=cases.inputs(ROOT), source_sha256=sha256(source).hexdigest(),
                  spans=spans, expressions=EXPRESSIONS, indices=indices, compiled_occurrence=name, linked=linked,
                  namespace=os.readlink('/proc/self/ns/net'), definitions=CASES, observations=[], pairs=[],
                  common_argv=COMMON_ARGV,
                  fixed_value_status='source-bounded pure-value proposal; independent source and mapping review pending',
                  accepted_pair_credit=0, release_critical_denominator=None, release_coverage_percent=None,
                  review_status='candidate observations only; independent review pending')
    for repeat in range(2):
        for case in CASES:
            for role, binary in [('instrumented', instrumented), ('ordinary', ordinary)]:
                directory = work/f'{repeat}-{case}-{role}'; directory.mkdir(); raw = directory/'case.profraw'
                row = dict(repeat=repeat, case=case, role=role, **observe(binary, case, directory, raw))
                if role == 'instrumented':
                    profile = directory/'case.profdata'
                    subprocess.run([llvm/'llvm-profdata', 'merge', raw, '-o', profile], check=True, capture_output=True)
                    export = subprocess.check_output([llvm/'llvm-cov', 'export', binary, f'-instr-profile={profile}', compiled_source])
                    (directory/'export.json.gz').write_bytes(gzip.compress(export, mtime=0))
                    data, = json.loads(export)['data']; matches = [f for f in data['functions'] if f['name'] == name]
                    require(len(matches) == 1 and matches[0]['count'] == 1, 'condition function invocation is ambiguous')
                    function, = matches
                    for index, span in zip(indices, spans, strict=True):
                        branch = function['branches'][index]
                        require(len(branch) == 9 and branch[-1] == 4 and branch[:4] == span and
                                Path(function['filenames'][branch[6]]) == compiled_source, 'compiled condition occurrence differs')
                    row.update(function_entries=1, counts=[function['branches'][i][4:6] for i in indices],
                               raw_sha256=sha(raw), export_sha256=sha256(export).hexdigest())
                    require(row['counts'] == expected_counts(CASES[case]['trace']), 'actual primitive evaluations differ')
                    compressed = gzip.compress(raw.read_bytes(), compresslevel=1, mtime=0)
                    archive = raw.with_name(raw.name+'.gz'); archive.write_bytes(compressed)
                    require(sha256(gzip.decompress(archive.read_bytes())).hexdigest() == row['raw_sha256'], 'profile archive recovery differs')
                    row['raw_archive_sha256'] = sha(archive)
                    raw.unlink(); profile.unlink()
                else:
                    require(not raw.exists(), 'ordinary control unexpectedly emitted a profile')
                report['observations'].append(row)
                (work/'report.json').write_text(json.dumps(report, indent=2)+'\n')
                print(repeat, case, role, 'passed', flush=True)
    for left, right, condition in PAIRS:
        first, second = CASES[left], CASES[right]
        require([i for i in range(4) if first['fixed_inputs'][i] != second['fixed_inputs'][i]] == [condition] and
                first['outcome'] != second['outcome'], 'source-context independence proposal differs')
        report['pairs'].append(dict(cases=[left, right], condition=condition,
                                    rule='unique-cause-compatible candidate; skipped values require source-proof review'))
    require(len({row['pid'] for row in report['observations']}) == 20, 'case process reused')
    (work/'report.json').write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--instrumented', type=Path, required=True)
    parser.add_argument('--ordinary', type=Path, required=True)
    parser.add_argument('--build-root', type=Path, default=ROOT,
                        help='source checkout used to compile the instrumented executable')
    args = parser.parse_args()
    collect(args.work.resolve(), args.instrumented.resolve(), args.ordinary.resolve(), args.build_root.resolve())
