"""Original periodic-edit expectations, fixed before the new observations.

Post-edit hypotheses come from the frozen automatic/manual overlap corpus.
Periodic execution must requalify them; a different observation is a finding,
not permission to regenerate this model from Rust or discard the failed run.
"""

import re

from capture_feed_transitions import MODES, validate_process
from compare_feed_automatic import expected
from compare_feed_edits import NEW, OLD
from compare_feed_schedule import ZERO_CLOCK, hour, integer, original_times
from compare_feed_transitions import cached
from compare_policy_lists import require


def oracle(mode, trigger, held_step):
    base = expected(mode)
    if trigger == 'manual-control':
        require(held_step == 3, 'periodic-edit manual observer boundary differs')
        return base[:3] + [dict(base[2], command='snapshot')] + base[3:]
    require(trigger == 'periodic' and integer(held_step) and 61 <= held_step <= 66,
            'periodic-edit hourly snapshot boundary differs')
    return (base[:2] + [dict(base[2], command='checkpoint')]
            + [dict(base[2], command='snapshot') for _ in range(held_step - 2)] + base[3:])


def validate_run(run, *, trigger, seen=None):
    require(type(run['schema']) is int and run['schema'] == 1
            and run['case'] == 'S04-LISTS-001/original-periodic-edits'
            and run['mode'] in MODES and run['state'] == 'complete',
            'periodic-edit completed identity differs')
    require(run['trigger'] == trigger and trigger in ('periodic', 'manual-control')
            and type(run['interval_hours']) is int and run['interval_hours'] == 1,
            'periodic-edit trigger or interval differs')
    require(run['namespace'] != run['outer_namespace']
            and all(isinstance(run[key], str) and re.fullmatch(r'net:\[\d+\]', run[key])
                    for key in ('namespace', 'outer_namespace')), 'periodic-edit isolation differs')
    require(run['initial_trigger'] == 'unmodified startup timer'
            and integer(run['initial_timer_wait_ms']) and 4000 <= run['initial_timer_wait_ms'] <= 12000,
            'periodic-edit initial timer differs')
    require(len(run['processes']) == 2, 'periodic-edit restart process missing')
    seen = set() if seen is None else seen
    for process in run['processes']:
        require(integer(process['pid']) and process['pid'] > 0 and process['pid'] not in seen,
                'periodic-edit process reused')
        validate_process(process)
        seen.add(process['pid'])
    steps = run['steps']
    held = run['held_step']
    required = oracle(run['mode'], trigger, held)
    require(len(steps) == len(required), 'periodic-edit readback set differs')
    original_times(steps)
    for observed, wanted in zip(steps, required):
        require(all(observed[key] == wanted[key] for key in ('command', 'role', 'allowed')),
                'periodic-edit command, role or allow membership differs')
        require(observed['blocked'] in (wanted['blocked_options'] or [wanted['blocked']]),
                'periodic-edit blocked membership differs')
        require(observed['automatic_refresh_enabled'] is observed['global_blocking_enabled']
                is observed['canary_configured'] is True, 'periodic-edit enabled/canary control differs')
        cache = {} if wanted['subject_cache'] is None else dict(
            subject=wanted['subject_cache'], canary=cached('canary', OLD))
        require(observed['cache'] == cache, 'periodic-edit accepted cache or validator differs')
    counts = [step['peer_request_count'] for step in steps]
    require(all(integer(value) and value <= len(run['peer_requests']) for value in counts)
            and counts == sorted(counts) and counts[-1] == len(run['peer_requests']),
            'periodic-edit HTTP readback counts differ')
    if trigger == 'manual-control':
        require(run['periodic_wait_ms'] is None, 'periodic-edit manual observer cannot claim an hourly wait')
    else:
        hour(run)
        require(abs(steps[held]['elapsed_ms'] - steps[2]['elapsed_ms'] - run['periodic_wait_ms']) <= 100,
                'periodic-edit hourly wait binding differs')
        require(all(step['last_updated_on_utc'] == steps[1]['last_updated_on_utc'] for step in steps[2:held+1]),
                'periodic-edit waiting aggregate clock advanced')
        require(all(0 <= b['elapsed_ms'] - a['elapsed_ms'] <= 65000
                    for a, b in zip(steps[2:held], steps[3:held+1])),
                'periodic-edit hourly observation gap')
    require(steps[-3]['last_updated_on_utc'] == steps[-2]['last_updated_on_utc'] == ZERO_CLOCK,
            'periodic-edit warm aggregate clock reset differs')
    subject = {
        'parser': [[], [OLD], [OLD], [NEW], [NEW]],
        'parser-aba': [[], [OLD], [OLD], [NEW], [NEW], [NEW]],
        'disabled': [[], [OLD], [NEW], [NEW]],
        'enabled-aba': [[], [OLD], [OLD], [NEW], [NEW]],
        'unchanged': [[], [OLD], [NEW], [NEW]],
    }[run['mode']]
    canaries = {'parser': 5, 'parser-aba': 6, 'disabled': 5, 'enabled-aba': 6, 'unchanged': 4}[run['mode']]
    for source, validators in [('subject', subject), ('canary', [[]] + [[OLD]] * (canaries - 1))]:
        require([row['validators'] for row in run['peer_requests'] if row['source'] == source] == validators,
                'periodic-edit per-source HTTP sequence differs')
    require(len(run['peer_requests']) == len(subject) + canaries, 'periodic-edit extra HTTP source')
    boundary = run['restart_peer_counts']
    require(boundary == dict(before_start=len(subject) + canaries - 2,
                             ready=len(subject) + canaries - 2,
                             after_manual_refresh=len(subject) + canaries),
            'periodic-edit restart HTTP boundary differs')
    return dict(mode=run['mode'], trigger=trigger, processes=2, readbacks=len(steps),
                http_requests=len(run['peer_requests']), elapsed_hour_credit=trigger == 'periodic',
                periodic_wait_ms=run['periodic_wait_ms'], independent_review='pending')
