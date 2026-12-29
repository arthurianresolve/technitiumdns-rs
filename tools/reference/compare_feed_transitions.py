"""Frozen original Q047 expectations for held list-role and enable transitions."""

import copy
import json
from pathlib import Path
import re

from capture_feed_transitions import MODES, validate_process
from compare_feed_edits import NEW, OLD
from compare_policy_lists import require
from replay_interrupted_feed import sha


def cached(marker, modified):
    return dict(sha256=sha(f'{marker}.lab.example.com\n'.encode()), modified=modified)


def expected(mode):
    """Derived only from independently observed original API and cache outcomes."""
    require(mode in MODES, 'unknown original transition mode')
    rows = []
    def row(command, role, blocked, allowed, marker=None, modified=None, validators=None):
        value = dict(command=command, role=role, blocked=blocked, allowed=allowed,
                     subject_cache=cached(marker, modified) if marker else None)
        if command == 'refresh':
            value['subject_validators'] = validators
        rows.append(value)

    row('block', 'block', [], [])
    row('refresh', 'block', [], [], validators=[])
    row('finish', 'block', ['old', 'canary'], [], 'old', OLD)
    row('refresh', 'block', ['old', 'canary'], [], 'old', OLD, [OLD])
    edits = {'parser': ['allow'], 'parser-aba': ['allow', 'block'],
             'disabled': ['disabled'], 'enabled-aba': ['disabled', 'block'],
             'unchanged': ['block']}[mode]
    for edit in edits:
        row(edit, edit, ['old', 'canary'], [], 'old', OLD)
    role = edits[-1]
    blocked = ['canary'] if role in ('allow', 'disabled') else ['obsolete', 'canary']
    allowed = ['obsolete'] if role == 'allow' else []
    row('finish', role, blocked, allowed, 'obsolete', NEW)
    if mode == 'disabled':
        role = 'block'
        row('block', role, blocked, allowed, 'obsolete', NEW)
    row('refresh', role, blocked, allowed, 'obsolete', NEW, [NEW])
    blocked = ['canary'] if role == 'allow' else ['current', 'canary']
    allowed = ['current'] if role == 'allow' else []
    row('finish', role, blocked, allowed, 'current', NEW)
    row('settled', role, blocked, allowed, 'current', NEW)
    row('refresh', role, blocked, allowed, 'current', NEW, [NEW])
    row('finish', role, blocked, allowed, 'current', NEW)
    return rows


def validate_run(run):
    require(type(run['schema']) is int and run['schema'] == 1 and run['case'] == 'S04-LISTS-001',
            'original transition identity differs')
    require(run['namespace'] != run['outer_namespace']
            and all(isinstance(value, str) and re.fullmatch(r'net:\[\d+\]', value)
                    for value in (run['namespace'], run['outer_namespace'])),
            'original transition isolation differs')
    require(len(run['processes']) == 2, 'original transition restart is missing')
    for process in run['processes']:
        require(type(process['pid']) is int and process['pid'] > 0, 'original transition process is missing')
        validate_process(process)
    require(run['processes'][0]['pid'] != run['processes'][1]['pid'], 'original transition process reused')
    oracle = expected(run['mode'])
    require(len(run['steps']) == len(oracle), 'original transition step set differs')
    for observed, required in zip(run['steps'], oracle):
        for field in ('command', 'role', 'blocked', 'allowed'):
            require(observed[field] == required[field], f'original transition {field} differs')
        require(observed['global_blocking_enabled'] is observed['canary_configured'] is True,
                'original transition independent canary is missing')
        require(observed['cache'].get('subject') == required['subject_cache'],
                'original transition subject cache differs')
        if required['command'] == 'refresh':
            require(observed['subject_validators'] == required['subject_validators'],
                    'original transition validator differs')
        if required['command'] in ('finish', 'settled'):
            require(observed['cache'] == dict(subject=required['subject_cache'], canary=cached('canary', OLD)),
                    'original transition completed cache or canary differs')
    # The two original fetches may reach the peer in either order. Retain the
    # recorded cross-source arrival order; qualify validators in each source's order.
    for source, validators in [('subject', [[], [OLD], [NEW], [NEW]]),
                               ('canary', [[], [OLD], [OLD], [OLD]])]:
        require([row['validators'] for row in run['peer_requests'] if row['source'] == source] == validators,
                'original transition HTTP work differs')
    require(len(run['peer_requests']) == 8, 'original transition has unexpected peer work')
    return len(oracle)


def validate(report):
    require(type(report['schema']) is int and report['schema'] == 1
            and report['case'] == 'S04-LISTS-001/original-transitions', 'original transition report identity differs')
    require(len(report['runs']) == 10, 'original transition run set differs')
    processes, variants, readbacks = set(), set(), 0
    for run in report['runs']:
        readbacks += validate_run(run)
        key = run['mode'], run['repeat']
        require(type(run['repeat']) is int and run['repeat'] in (1, 2) and key not in variants,
                'original transition variant is reused')
        variants.add(key)
        for process in run['processes']:
            require(process['pid'] not in processes, 'original transition process reused')
            processes.add(process['pid'])
    require(variants == {(mode, repeat) for mode in MODES for repeat in (1, 2)},
            'original transition variants are missing')
    return dict(variants=10, original_processes=len(processes), settings_readbacks=readbacks,
                marker_membership_checks=readbacks * 8,
                scope='Original API and internal core state only; Rust comparison and independent disposition remain separate.')


def controls(report):
    mutations = [
        (lambda r: r['runs'].pop(), 'run set'),
        (lambda r: r['runs'][0].update(namespace=r['runs'][0]['outer_namespace']), 'isolation'),
        (lambda r: r['runs'][0]['steps'][4].update(role='block'), 'role'),
        (lambda r: r['runs'][0]['steps'][5].update(allowed=[]), 'allowed'),
        (lambda r: r['runs'][0]['steps'][2]['cache']['subject'].update(sha256='0' * 64), 'cache'),
        (lambda r: r['runs'][0]['steps'][3].update(subject_validators=[]), 'validator'),
        (lambda r: r['runs'][0]['steps'][2].update(canary_configured=False), 'canary'),
        (lambda r: r['runs'][0]['processes'][1].update(pid=r['runs'][0]['processes'][0]['pid']), 'process reused'),
        (lambda r: r['runs'][0]['peer_requests'].pop(), 'HTTP work'),
        (lambda r: r['runs'][0]['processes'][0].update(runtime='0.0.0'), 'reference build'),
        (lambda r: r['runs'][1]['processes'][0].update(pid=r['runs'][0]['processes'][0]['pid']), 'process reused'),
        (lambda r: r['runs'][1].update(repeat=1), 'variant is reused'),
        (lambda r: r['runs'][0]['processes'].pop(), 'restart'),
        (lambda r: r['runs'][-1]['steps'][5].update(blocked=['old', 'canary']), 'blocked'),
        (lambda r: r['runs'][0]['steps'][-2].update(allowed=[]), 'allowed'),
    ]
    for mutate, reason in mutations:
        changed = copy.deepcopy(report)
        mutate(changed)
        try:
            validate(changed)
        except ValueError as error:
            require(reason in str(error), f'original transition control failed for another reason: {error}')
        else:
            raise ValueError(f'original transition control accepted: {reason}')
    return len(mutations)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    report = json.loads(args.report.read_bytes())
    print(json.dumps(dict(**validate(report), controls_rejected=controls(report)), indent=2))
