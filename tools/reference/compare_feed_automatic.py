"""Independent original expectations for timer-enabled Q047 refresh overlap."""

import copy
import json
from pathlib import Path

from capture_feed_transitions import MODES, validate_process
from compare_feed_edits import NEW, OLD
from compare_feed_transitions import cached
from compare_policy_lists import require


def expected(mode):
    require(mode in MODES, 'unknown automatic transition mode')
    rows = []
    role, blocked, allowed, marker, modified = 'block', [], [], None, None

    def row(command, blocked_options=None):
        rows.append(dict(command=command, role=role, blocked=blocked.copy(), allowed=allowed.copy(),
                         subject_cache=cached(marker, modified) if marker else None,
                         blocked_options=blocked_options))

    row('block')
    blocked, marker, modified = ['old', 'canary'], 'old', OLD
    row('finish')
    row('refresh')
    edits = {'parser': ['allow'], 'parser-aba': ['allow', 'block'],
             'disabled': ['disabled'], 'enabled-aba': ['disabled', 'block'],
             'unchanged': ['block']}[mode]
    for edit in edits:
        role = edit
        # A disabled edit can finish its independent canary-only reload before
        # settings/get. The following finish must observe the completed state.
        row(edit, [blocked.copy(), ['canary']] if edit == 'disabled' else None)
        if mode == 'unchanged':
            continue
        if edit == 'disabled':
            blocked, allowed = ['canary'], []
        else:
            marker, modified = 'current', NEW
            blocked = ['canary'] if role == 'allow' else ['current', 'canary']
            allowed = ['current'] if role == 'allow' else []
        row('finish')
    row('checkpoint')
    marker, modified = 'obsolete', NEW
    blocked = ['canary'] if role in ('allow', 'disabled') else ['obsolete', 'canary']
    allowed = ['obsolete'] if role == 'allow' else []
    row('finish')
    if mode == 'disabled':
        role = 'block'
        row('block')
    else:
        row('refresh')
    marker = 'current'
    blocked = ['canary'] if role == 'allow' else ['current', 'canary']
    allowed = ['current'] if role == 'allow' else []
    for command in ('finish', 'settled', 'refresh', 'finish'):
        row(command)
    return rows


def validate(report):
    require(type(report['schema']) is int and report['schema'] == 1
            and report['case'] == 'S04-LISTS-001/original-automatic', 'automatic report identity differs')
    require(len(report['runs']) == 10, 'automatic run set differs')
    variants, processes, readbacks, requests = set(), set(), 0, 0
    for run in report['runs']:
        mode = run['mode']
        oracle = expected(mode)
        key = mode, run['repeat']
        require(type(run['repeat']) is int and run['repeat'] in (1, 2) and key not in variants,
                'automatic variant is reused')
        variants.add(key)
        require(run['schema'] == 1 and run['case'] == 'S04-LISTS-001', 'automatic run identity differs')
        require(run['namespace'] != run['outer_namespace'], 'automatic isolation differs')
        require(run['initial_trigger'] == 'unmodified startup timer'
                and type(run['initial_timer_wait_ms']) is int
                and 4000 <= run['initial_timer_wait_ms'] <= 12000, 'automatic timer observation differs')
        require(len(run['processes']) == 2, 'automatic restart is missing')
        for process in run['processes']:
            require(type(process['pid']) is int and process['pid'] > 0
                    and process['pid'] not in processes, 'automatic process reused')
            validate_process(process)
            processes.add(process['pid'])
        require(len(run['steps']) == len(oracle), 'automatic step set differs')
        for observed, required in zip(run['steps'], oracle):
            for name in ('command', 'role', 'allowed'):
                require(observed[name] == required[name], f'automatic {name} differs')
            options = required['blocked_options'] or [required['blocked']]
            require(observed['blocked'] in options, 'automatic blocked membership differs')
            require(observed['automatic_refresh_enabled'] is observed['global_blocking_enabled']
                    is observed['canary_configured'] is True, 'automatic enabled/canary control differs')
            require(observed['cache'].get('subject') == required['subject_cache'], 'automatic subject cache differs')
            if required['command'] in ('finish', 'settled', 'checkpoint'):
                require(observed['cache'] == dict(subject=required['subject_cache'], canary=cached('canary', OLD)),
                        'automatic completed cache differs')
        validators = {
            'parser': [[], [OLD], [OLD], [NEW], [NEW]],
            'parser-aba': [[], [OLD], [OLD], [NEW], [NEW], [NEW]],
            'disabled': [[], [OLD], [NEW], [NEW]],
            'enabled-aba': [[], [OLD], [OLD], [NEW], [NEW]],
            'unchanged': [[], [OLD], [NEW], [NEW]],
        }[mode]
        canary_count = {'parser': 5, 'parser-aba': 6, 'disabled': 5,
                        'enabled-aba': 6, 'unchanged': 4}[mode]
        for source, expected_validators in [('subject', validators),
                                             ('canary', [[]] + [[OLD]] * (canary_count - 1))]:
            require([row['validators'] for row in run['peer_requests'] if row['source'] == source]
                    == expected_validators, 'automatic per-source HTTP work differs')
        require(len(run['peer_requests']) == len(validators) + canary_count,
                'automatic unexpected HTTP source')
        readbacks += len(oracle)
        requests += len(run['peer_requests'])
    require(variants == {(mode, repeat) for mode in MODES for repeat in (1, 2)},
            'automatic variants are missing')
    return dict(variants=len(variants), original_processes=len(processes), settings_readbacks=readbacks,
                marker_membership_checks=readbacks * 8, http_requests=requests,
                scope='Startup timer and automatic edit-triggered original observations; '
                      'hourly expiry, DNS wire parity, daemon scheduler parity and independent review remain separate.')


def controls(report):
    mutations = [
        (lambda r: r['runs'].pop(), 'run set'),
        (lambda r: r['runs'][0].update(initial_trigger='manual refresh'), 'timer'),
        (lambda r: r['runs'][0].update(initial_timer_wait_ms=0), 'timer'),
        (lambda r: r['runs'][0].update(namespace=r['runs'][0]['outer_namespace']), 'isolation'),
        (lambda r: r['runs'][0]['processes'][1].update(pid=r['runs'][0]['processes'][0]['pid']), 'process reused'),
        (lambda r: r['runs'][0]['steps'][4].update(allowed=[]), 'allowed'),
        (lambda r: r['runs'][0]['steps'][6].update(allowed=['current']), 'allowed'),
        (lambda r: r['runs'][0]['steps'][4]['cache']['subject'].update(sha256='0' * 64), 'cache'),
        (lambda r: r['runs'][0]['steps'][3].update(automatic_refresh_enabled=False), 'enabled/canary'),
        (lambda r: r['runs'][0]['peer_requests'].pop(), 'HTTP work'),
        (lambda r: r['runs'][-1]['peer_requests'].append(dict(source='subject', validators=[OLD])), 'HTTP work'),
        (lambda r: r['runs'][0]['steps'][-2].update(allowed=[]), 'allowed'),
    ]
    for mutate, reason in mutations:
        changed = copy.deepcopy(report)
        mutate(changed)
        try:
            validate(changed)
        except ValueError as error:
            require(reason in str(error), f'automatic control failed for another reason: {error}')
        else:
            raise ValueError(f'automatic control accepted: {reason}')
    return len(mutations)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    report = json.loads(args.report.read_bytes())
    print(json.dumps(dict(**validate(report), controls_rejected=controls(report)), indent=2))
