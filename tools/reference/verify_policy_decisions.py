"""Validate historical and refreshed S04 decision records without an LLVM installation."""

import hashlib
import json
import re
import subprocess

from compare_policy_lists import require
from compare_resolver_validation import same_record
from rust_source_projection import normalize_rust


def checked_sources(root, report, current):
    """Keep the measured blob exact and allow comment-only current Rust edits."""
    commit = report['commit']
    require(re.fullmatch('[0-9a-f]{40}', commit), 'invalid S04 commit')
    files = {}
    for path, digest in report['inputs'].items():
        data = subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=root)
        require(hashlib.sha256(data).hexdigest() == digest, f'{path} differs at measured commit')
        if current:
            current_data = (root / path).read_bytes()
            if path.endswith('.rs'):
                require(normalize_rust(path, current_data.decode()) == normalize_rust(path, data.decode()),
                        f'{path} has code changes since S04 measurement')
            else:
                require(current_data == data, f'{path} changed since S04 measurement')
        if path.endswith('.rs'):
            files[path] = data.decode().splitlines()
    if 'decisions' in report:
        for item in report['decisions'].values():
            coordinates = zip(item['condition_order'], item['coordinates'], strict=True)
            check_spans(files[item['source']], coordinates)
    else:
        sets = ([report['conditions']] if 'conditions' in report
                else [*report['txt_conditions'].values(), report['ede_condition']])
        for conditions in sets:
            check_spans(files[report['source']], conditions.items())


def check_spans(lines, coordinates):
    for text, (line, column) in coordinates:
        require(line > 0 and column > 0 and lines[line - 1][column - 1:].startswith(text),
                f'S04 source span differs for {text}')


def vector(row, expected):
    counts = [{'T': [1, 0], 'F': [0, 1], '-': [0, 0]}[char] for char in expected or '-']
    require(row['path'] == expected and same_record(row['branch_counts_true_false'], counts),
            'S04 missing, repeated or incorrect operand')
    require(row['occurrence'].startswith('_R'), 'S04 missing compiled symbol')
    if 'invocations' in row:
        require(same_record(row['invocations'], int(expected is not None)), 'S04 gate invocation count differs')


def validate(report, baseline):
    observations = report['observations']
    require(same_record(report['build'], baseline['build']) and report['scope'] == baseline['scope']
            and same_record(report['controls_rejected'], baseline['controls_rejected'])
            and same_record(report['pairs'], baseline['pairs'])
            and same_record(report.get('open_conditions'), baseline.get('open_conditions')),
            'S04 build, scope, controls or pair proof differs')
    rows = {}
    binaries = set()
    symbols = {}
    profiles = set()
    for row, original in zip(observations, baseline['observations'], strict=True):
        case = row.get('case', row.get('id'))
        require(case == original.get('case', original.get('id')) and case not in rows
                and same_record(row['application'], original['application']), 'S04 case or application differs')
        for field in ('input', 'decision', 'rules', 'resolver_wire_sha256', 'stimulus', 'backend'):
            require(same_record(row.get(field), original.get(field)), f'S04 {field} differs')
        digest = row['evaluation']
        require(re.fullmatch('[0-9a-f]{64}', digest) and digest not in profiles, 'S04 profile reuse')
        profiles.add(digest)
        binaries.add(row.get('binary_sha256', report.get('binary_sha256')))
        if 'txt_guard' in row:
            stimulus = row['stimulus']
            path = ('F-' if stimulus['type'] != 'TXT' else 'TT' if stimulus['reporting'] else 'TF')
            ede = None if path == 'TT' else 'T' if stimulus['edns'] and stimulus['reporting'] else 'F'
            vector(row['txt_guard'], path)
            vector(row['ede_gate'], ede)
            gate = row['ede_gate']['occurrence']
            require(symbols.setdefault('ede', gate) == gate, 'S04 EDE occurrence differs')
            symbol = row['txt_guard']['occurrence']
            decision = row['backend']
            outcome = path == 'TT'
        else:
            path = original['path']
            vector(row, path)
            decision = row.get('decision', report.get('decision'))
            symbol = row['occurrence']
            if 'rules' in row:
                outcome = path[0] == 'T' or path[2] == 'T'
                if row['rules']:
                    prior, contender = (row['rules'][key] for key in ('prior', 'contender'))
                    values = [len(contender) > len(prior), len(contender) == len(prior), prior.startswith('*.')]
                    require(same_record(values, row['rules']['condition_values'])
                            and all(ch == '-' or (ch == 'T') == v for ch, v in zip(path, values, strict=True)),
                            'S04 precedence rule stimulus differs')
            else:
                outcome = path in ('TTT', 'TFTT')
            require(row['outcome'] is outcome, 'S04 decision outcome differs')
        require(symbols.setdefault(decision, symbol) == symbol, 'S04 compiled occurrence differs')
        rows[case] = decision, path, outcome
    require(len(binaries) == 1 and re.fullmatch('[0-9a-f]{64}', binaries.pop()), 'S04 binary differs')
    targets = {'address': 2, 'scope': 3, 'type': 0, 'reporting': 1,
               'check_cnames': 0, 'resolved.is_answer_to(query)': 1, '!resolved.is_signed()': 2}
    for pair in report['pairs']:
        left, right = (rows[case] for case in pair['cases'])
        target = pair.get('target', pair.get('condition'))
        index = target - 1 if type(target) is int else targets[target]
        require(left[0] == right[0] and left[2] != right[2] and {left[1][index], right[1][index]} == {'T', 'F'}
                and all(i == index or a == b or '-' in (a, b)
                        for i, (a, b) in enumerate(zip(left[1], right[1], strict=True))),
                'S04 target not isolated')


def verify_policy_decisions(root, historical, commits):
    """Check all measured revisions against the original decisions and the newest against HEAD."""
    require(commits and len(commits) == len(set(commits)), 'missing or repeated S04 policy revision')
    base = root / 'evidence/s04'
    expected = {path.name: json.loads(path.read_bytes()) for path in historical}
    for report in expected.values():
        checked_sources(root, report, False)
        validate(report, report)
    # The first two archives combine measurements from multiple source commits.
    cohorts = [(base / 'current', None), (base / 'policy-68dc24e0', None)]
    cohorts.extend((base / f'policy-{commit[:8]}', commit) for commit in commits)
    for folder, commit in cohorts:
        require({p.name for p in folder.glob('*.json')} == set(expected), 'S04 refresh set differs')
        for name, baseline in expected.items():
            report = json.loads((folder / name).read_bytes())
            require(commit is None or report['commit'] == commit,
                    'S04 policy profiles require the same measured source')
            checked_sources(root, report, commit == commits[-1])
            validate(report, baseline)
