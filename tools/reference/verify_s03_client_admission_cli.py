#!/usr/bin/env python3
"""Validate observed admission-option pairs; source-value proof remains reviewable."""
import argparse
import copy
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
from s03_cohort import CURRENT
REPORT = CURRENT/'client-admission-cli.json'
sys.path.insert(0, str(ROOT/'tools/decision-coverage'))
import s03_client_admission_cli as capture
from runtime_source import same_runtime_source, validate_runtime_source


def require(value, message):
    if not value:
        raise ValueError(message)


def same(a, b):
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def validate(report):
    require(set(report) == {'schema', 'case', 'build_source_commit', 'runtime_source',
            'inventory_sha256', 'ordinary_record_sha256', 'binary_sha256', 'collector_sha256',
            'helper_sha256', 'source_sha256', 'spans', 'expressions', 'indices',
            'compiled_occurrence', 'linked', 'namespace', 'definitions', 'observations',
            'pairs', 'common_argv', 'fixed_value_status', 'accepted_pair_credit',
            'release_critical_denominator', 'release_coverage_percent', 'review_status'},
            'report fields differ')
    require(type(report['schema']) is int and report['schema'] == 1 and report['case'] == 'S03-CLIENT-FAIRNESS-001/cli' and
            type(report['accepted_pair_credit']) is int and report['accepted_pair_credit'] == 0 and
            report['release_critical_denominator'] is report['release_coverage_percent'] is None and
            report['review_status'] == 'candidate observations only; independent review pending' and
            report['fixed_value_status'] == 'source-bounded pure-value proposal; independent source and mapping review pending',
            'acceptance, denominator or source-proof claim differs')
    inventory = json.loads(gzip.decompress(capture.INVENTORY.read_bytes()))
    ordinary = json.loads(capture.ORDINARY.read_bytes())
    source_commit = report['build_source_commit']
    source_bytes = subprocess.check_output(
        ['git', 'show', f'{source_commit}:{capture.SOURCE}'], cwd=ROOT,
    )
    require(report['inventory_sha256'] == capture.sha(capture.INVENTORY) and
            report['ordinary_record_sha256'] == capture.sha(capture.ORDINARY) and
            report['collector_sha256'] == capture.sha(ROOT/'tools/decision-coverage/s03_client_admission_cli.py') and
            report['helper_sha256'] == capture.cases.inputs(ROOT) and
            report['source_sha256'] == sha256(source_bytes).hexdigest(),
            'collector, source or input binding differs')
    require(report['build_source_commit'] == inventory['build']['source_commit'] and
            same_runtime_source(ROOT, ordinary['source_commit'], inventory['build']['source_commit']) and
            report['binary_sha256'] == dict(instrumented=inventory['build']['binary_sha256'], ordinary=ordinary['binary_sha256']),
            'actual executable or source snapshot differs')
    validate_runtime_source(report['runtime_source'], ROOT, report['build_source_commit'])
    sites = capture.condition_sites(inventory, source_bytes)
    name = sites[0]['compiled_occurrences'][0][0]
    require(report['compiled_occurrence'] == name and same(report['indices'], [s['compiled_occurrences'][0][1] for s in sites]) and
            same(report['linked'], inventory['functions'][name]['linked']) and len(report['linked']['mappings']) == 1 and
            len(report['linked']['counter_records']) == 1 and same(report['spans'], [site['span'] for site in sites]) and
            report['expressions'] == capture.EXPRESSIONS, 'compiled condition attribution differs')
    require(same(report['definitions'], capture.CASES), 'independent input/expectation definitions differ')
    require(report['common_argv'] == capture.COMMON_ARGV, 'common CLI inputs differ')
    require(type(report['namespace']) is str and re.fullmatch(r'net:\[\d+\]', report['namespace']),
            'network namespace identity missing')
    expected_order = [(repeat, case, role) for repeat in range(2) for case in capture.CASES for role in ('instrumented', 'ordinary')]
    require([(r['repeat'], r['case'], r['role']) for r in report['observations']] == expected_order and
            all(type(r['repeat']) is int and type(r['pid']) is int and r['pid'] > 0 for r in report['observations']) and
            len({r['pid'] for r in report['observations']}) == 20, 'case order/process identity differs')
    rows = {}
    for row in report['observations']:
        fields = {'repeat', 'case', 'role', 'pid', 'argv', 'application', 'outcome', 'case_verdict'}
        if row['role'] == 'instrumented':
            fields |= {'function_entries', 'counts', 'raw_sha256', 'export_sha256', 'raw_archive_sha256'}
        require(set(row) == fields, 'observation fields differ')
        definition = capture.CASES[row['case']]; app = row['application']
        require(set(app) == {'exit', 'stderr', 'readiness'}, 'application outcome fields differ')
        require(row['argv'] == capture.COMMON_ARGV + definition['options'], 'actual case inputs differ')
        if row['case'] == 'base':
            expected = dict(exit=0, stderr='', readiness=['admin', 'DNS'])
            require(same(app, expected), 'baseline application outcome differs')
        elif row['case'] == 'listener':
            require(type(app['exit']) is int and app['exit'] == 1 and app['readiness'] == [] and
                    app['stderr'].endswith('No such file or directory (os error 2)\n'), 'listener fixture outcome differs')
        else:
            expected = dict(exit=2, stderr='tdnsd: '+capture.POLICY_ERROR+'\n', readiness=[])
            require(same(app, expected), 'admission policy outcome differs')
        require(row['case_verdict'] == 'pass' and type(row['outcome']) is bool and row['outcome'] == definition['outcome'],
                'case verdict or actual gate outcome differs')
        if row['role'] == 'instrumented':
            require(type(row['function_entries']) is int and row['function_entries'] == 1 and
                    all(type(n) is int for pair in row['counts'] for n in pair) and
                    same(row['counts'], capture.expected_counts(definition['trace'])), 'actual invocation/evaluation counts differ')
            require(all(type(row[k]) is str and re.fullmatch('[a-f0-9]{64}', row[k])
                        for k in ('raw_sha256', 'export_sha256', 'raw_archive_sha256')),
                    'raw artifact identity missing')
        else:
            require(not any(k in row for k in ('function_entries', 'counts', 'raw_sha256')), 'ordinary executable borrowed profile credit')
        rows[row['repeat'], row['case'], row['role']] = row
    for repeat in range(2):
        for case in capture.CASES:
            require(same(rows[repeat, case, 'instrumented']['application'], rows[repeat, case, 'ordinary']['application']),
                    'instrumented/ordinary observable control differs')
    expected_pairs = [dict(cases=[left, right], condition=condition,
                           rule='unique-cause-compatible candidate; skipped values require source-proof review')
                      for left, right, condition in capture.PAIRS]
    require(same(report['pairs'], expected_pairs), 'condition pair endpoint/rule differs')
    for left, right, condition in capture.PAIRS:
        first, second = capture.CASES[left], capture.CASES[right]
        require([i for i in range(4) if first['fixed_inputs'][i] != second['fixed_inputs'][i]] == [condition] and
                first['outcome'] != second['outcome'] and first['trace'][condition] is not None and second['trace'][condition] is not None,
                'source-context independence proposal differs')
    return len(report['pairs'])


def controls(report):
    validate(report)
    changes = [lambda r: r['observations'].pop(),
               lambda r: r['observations'][0].update(function_entries=2),
               lambda r: r['observations'][0]['counts'][0].__setitem__(1, True),
               lambda r: r['observations'][0]['counts'][3].__setitem__(0, 1),
               lambda r: r['observations'][1].update(counts=[[0, 1]]*4),
               lambda r: r['observations'][0]['argv'].extend(['--encrypted-streams-per-client', '1']),
               lambda r: r['pairs'][0].update(condition=1),
               lambda r: r['pairs'][0].update(rule='accepted unique cause'),
               lambda r: r['definitions']['base']['fixed_inputs'].__setitem__(3, False),
               lambda r: r.update(accepted_pair_credit=4),
               lambda r: r.update(release_coverage_percent=100),
               lambda r: r.update(release_critical_denominator=4),
               lambda r: r['observations'][0].update(case_verdict='fail'),
               lambda r: r['observations'][1]['application'].update(exit=1),
               lambda r: r['observations'][0].update(raw_sha256=''),
               lambda r: r['observations'][1].update(export_sha256='0'*64),
               lambda r: r['observations'][0].update(role='ordinary'),
               lambda r: r['observations'][2].update(pid=r['observations'][0]['pid']),
               lambda r: r.update(inventory_sha256='0'*64),
               lambda r: r['binary_sha256'].update(instrumented='0'*64),
               lambda r: r['binary_sha256'].update(ordinary='0'*64),
               lambda r: r.update(compiled_occurrence='another compiled copy'),
               lambda r: r['indices'].__setitem__(0, True),
               lambda r: r['spans'][0].__setitem__(0, 1),
               lambda r: r['linked']['counter_records'].clear(),
               lambda r: r.update(independent_review='approved')]
    for change in changes:
        altered = copy.deepcopy(report); change(altered)
        try:
            validate(altered)
        except ValueError:
            continue
        raise ValueError('CLI pair mutation was credited')
    return len(changes)


def verify():
    report = json.loads(REPORT.read_bytes())
    return validate(report)


def compiled_function(report, exported, row):
    data, = json.loads(exported)['data']
    matches = [f for f in data['functions'] if f['name'] == report['compiled_occurrence']]
    require(len(matches) == 1, 'raw compiled function attribution is ambiguous')
    function, = matches
    require(type(function['count']) is int and function['count'] == row['function_entries'],
            'raw invocation count differs')
    sources = set()
    for index, span, expected in zip(report['indices'], report['spans'], row['counts'], strict=True):
        branch = function['branches'][index]
        require(len(branch) == 9 and all(type(n) is int for n in branch) and branch[-1] == 4 and
                branch[:4] == span and branch[4:6] == expected, 'raw primitive observations differ')
        source = Path(function['filenames'][branch[6]])
        require(source.is_absolute() and source.as_posix().endswith('/'+capture.SOURCE),
                'raw condition belongs to a different source file')
        sources.add(source)
    require(len(sources) == 1, 'raw conditions span different source files')
    return sources.pop()


def audit(report, work, binary):
    validate(report)
    require(capture.sha(binary) == report['binary_sha256']['instrumented'], 'raw audit executable differs')
    llvm = Path(subprocess.check_output(['rustc', '+nightly-2026-11-09', '--print', 'sysroot'], text=True).strip())/'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    inventory = json.loads(gzip.decompress(capture.INVENTORY.read_bytes()))
    require(all(capture.sha(llvm/tool) == digest for tool, digest in inventory['build']['llvm_sha256'].items()),
            'raw audit LLVM identity differs')
    reconstructed = 0
    for row in report['observations']:
        if row['role'] != 'instrumented':
            continue
        folder = work/f'{row["repeat"]}-{row["case"]}-instrumented'; archive = folder/'case.profraw.gz'
        raw = gzip.decompress(archive.read_bytes())
        require(capture.sha(archive) == row['raw_archive_sha256'] and sha256(raw).hexdigest() == row['raw_sha256'], 'raw profile archive differs')
        retained = gzip.decompress((folder/'export.json.gz').read_bytes())
        require(sha256(retained).hexdigest() == row['export_sha256'], 'retained export identity differs')
        # Select the actual mapping's source path, so the raw build remains
        # auditable after moving the evidence checkout to another worktree.
        source = compiled_function(report, retained, row)
        with tempfile.TemporaryDirectory(dir=work) as temporary:
            temporary = Path(temporary); (temporary/'case.profraw').write_bytes(raw)
            subprocess.run([llvm/'llvm-profdata', 'merge', temporary/'case.profraw', '-o', temporary/'case.profdata'],
                           check=True, capture_output=True)
            exported = subprocess.check_output([llvm/'llvm-cov', 'export', binary,
                                               f'-instr-profile={temporary/"case.profdata"}', source])
        require(sha256(exported).hexdigest() == row['export_sha256'] and
                retained == exported, 'raw export reconstruction differs')
        compiled_function(report, exported, row)
        reconstructed += 1
    return reconstructed


if __name__ == '__main__':
    args = argparse.ArgumentParser(description=__doc__); args.add_argument('report', type=Path)
    args.add_argument('--work', type=Path); args.add_argument('--binary', type=Path)
    parsed = args.parse_args(); report = json.loads(parsed.report.read_bytes())
    print(validate(report), 'candidate pairs;', controls(report), 'rejection controls; independent source-proof review remains open')
    if parsed.work:
        require(parsed.binary is not None, 'supply the actual instrumented executable')
        print(audit(report, parsed.work.resolve(), parsed.binary.resolve()), 'raw profile/export reconstructions match; no accepted coverage credit')
