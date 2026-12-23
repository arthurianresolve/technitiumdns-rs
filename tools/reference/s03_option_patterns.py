"""Validate the demonstrated Option-pattern observer, without release approval."""

import json
import re

from compare_policy_lists import require
from verify_s03_matrix import sha


SOURCE = 'tools/decision-coverage/source-inventory/fixtures/option_patterns.rs'
INPUTS = (SOURCE, 'tools/decision-coverage/s03_option_patterns.py',
          'tools/reference/s03_option_patterns.py')
FLAGS = ['--edition=2024', '-Copt-level=3', '-Ccodegen-units=16']
INSTRUMENTATION = ['-Cinstrument-coverage', '-Zcoverage-options=condition']
EXPECTED = {'some': ('54\n', [1, 0, 1]), 'none': ('80\n', [0, 1, 1]),
            'many-some': ('162\n', [3, 0, 3]), 'many-none': ('240\n', [0, 3, 3]),
            'mixed': ('188\n', [2, 1, 3])}
FUNCTIONS = ('let_value', 'if_value', 'let_reference', 'if_reference')


def pattern_span(root, name):
    lines = (root / SOURCE).read_bytes().splitlines()
    signatures = [index for index, line in enumerate(lines) if line.startswith(f'fn {name}('.encode())]
    require(len(signatures) == 1, 'S03 Option observer function source differs')
    index = signatures[0] + 1
    line = lines[index]
    prefix = b'let Some(value)' if name.startswith('let_') else b'if let Some(value)'
    require(line.strip().startswith(prefix) and line.count(b'Some(value)') == 1,
            'S03 Option observer declaration differs')
    column = line.index(b'Some(value)') + 1
    return [index+1, column, index+1, column+len(b'Some(value)')]


def inputs(root):
    return {path: sha(root / path) for path in INPUTS}


def validate(root, base, data):
    counters = json.loads((root / 'evidence/s03/current/counters.json').read_bytes())
    require(data['schema'] == 'technitiumdns-rs.s03-option-pattern-observer.v1'
            and data['inputs'] == inputs(root) and data['compiler'] == base['compiler']
            and data['stable_compiler'].startswith('rustc 1.99.1 ')
            and data['flags'] == FLAGS and data['instrumentation'] == INSTRUMENTATION
            and data['llvm_cov_sha256'] == base['llvm_cov_sha256']
            and data['llvm_profdata_sha256'] == counters['llvm_profdata_sha256']
            and data['review_status'] == 'observed compiler behavior; independent qualification review pending'
            and data['scope_status'] == 'single Option::Some patterns only; no tuple, slice, guard or macro qualification'
            and data['release_coverage_percent'] is None and data['release_denominator'] is None,
            'S03 Option observer identity or qualification claim differs')
    for field in ('binary_sha256', 'ordinary_sha256', 'llvm_profdata_sha256'):
        require(re.fullmatch('[a-f0-9]{64}', data[field]) is not None, 'S03 Option observer artifact digest differs')
    require(data['binary_sha256'] != data['ordinary_sha256'], 'S03 Option observer build identities alias')
    require(data['sites'].keys() == set(FUNCTIONS), 'S03 Option observer sites differ')
    source = (root / SOURCE).read_bytes()
    symbols = set()
    for name, site in data['sites'].items():
        require(set(site) == {'symbol', 'branch_index', 'span'}
                and re.search(rf'{len(name)}{name}$', site['symbol']) is not None
                and site['symbol'] not in symbols and type(site['branch_index']) is int
                and site['branch_index'] == 0 and isinstance(site['span'], list) and len(site['span']) == 4
                and all(type(value) is int and value > 0 for value in site['span']),
                'S03 Option observer compiled site differs')
        symbols.add(site['symbol'])
        require(site['span'] == pattern_span(root, name), 'S03 Option observer source ownership differs')
        line, column, end, stop = site['span']
        lines = source.splitlines()
        require(line == end and 1 <= line <= len(lines)
                and lines[line-1][column-1:stop-1] == b'Some(value)', 'S03 Option observer pattern span differs')
    require(isinstance(data['trials'], list) and len(data['trials']) == 2,
            'S03 Option observer requires two trials')
    profiles = set()
    for trial in data['trials']:
        require(trial.keys() == EXPECTED.keys(), 'S03 Option observer cases differ')
        for case, row in trial.items():
            stdout, counts = EXPECTED[case]
            require(set(row) == {'profile_sha256', 'outcome', 'ordinary', 'counts'}
                    and row['outcome'] == row['ordinary'] == dict(exit=0, stdout=stdout, stderr='')
                    and all(type(row[label]['exit']) is int for label in ('outcome', 'ordinary')),
                    'S03 Option observer application outcome differs')
            digest = row['profile_sha256']
            require(re.fullmatch('[a-f0-9]{64}', digest) is not None and digest not in profiles,
                    'S03 Option observer profile reused or invalid')
            profiles.add(digest)
            require(row['counts'].keys() == set(FUNCTIONS)
                    and all(isinstance(value, list) and len(value) == 3
                            and all(type(n) is int and n >= 0 for n in value) and value == counts
                            for value in row['counts'].values()), 'S03 Option observer actual counts differ')
    return 20
