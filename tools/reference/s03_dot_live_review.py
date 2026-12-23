"""Validate time-bounded DoT liveness pairs in their compiled reaper."""

from compare_policy_lists import require
import s03_dot_live_cases as live
from s03_transport_trials import validate as validate_trials


def validate(root, base, extensions, report, reports, linked):
    require(report['clock'] == 'clock_gettime(CLOCK_MONOTONIC)', 'S03 DoT clock differs')
    result = validate_trials(root, base, extensions, report, reports, linked, live, 'DoT liveness')
    for trial in report['trials']:
        for case, row in trial.items():
            elapsed = row['elapsed_ns']
            lower, upper = (60, 70) if case == 'age' else (10, 20)
            require(set(elapsed) == {'ordinary', 'instrumented'}
                    and all(type(t) is int and lower * 10**9 < t < upper * 10**9 for t in elapsed.values()),
                    'S03 DoT process lifetime outside proof bounds')
    return result


def pairs(extensions, report):
    keys = ['49.0', '50.0']
    symbols = {extensions['sites'][i]['occurrences'][0]['compiled_occurrence'] for i in (49, 50)}
    require(len(symbols) == 1, 'mixed DoT liveness decision')
    for trial in report['trials']:
        for case, row in trial.items():
            idle, age = [row['extensions'].get(key) for key in keys]
            require(idle is not None and age is not None and idle[2] == age[2], 'missing DoT liveness invocation')
            calls = idle[2]
            if case == 'idle':
                require(idle == [0, 1, 1] and age == [0, 0, 1], 'DoT idle reaper trace differs')
            else:
                expired = int(case == 'age')
                require(calls >= 1 + expired and idle == [calls, 0, calls] and age == [calls-expired, expired, calls],
                        'DoT renewal or final age trace differs')
    return {
        '49.0': dict(cases=['S03-DOT-LIVE-IDLE', 'S03-DOT-LIVE-RENEW'], operands=keys,
                     traces=['F-', 'TT'], decisions=[False, True],
                     non_target_proof='The idle case has one reaper invocation. All renewed-case invocations evaluate TT. '
                     'Both full daemon lifetimes are measured below 20 seconds on the unmodified Linux monotonic clock. '
                     'Their entry opened after process creation; its age is therefore below 60 seconds even when skipped. '
                     'Only the last-use comparison changes truth value.'),
        '50.0': dict(cases=['S03-DOT-LIVE-AGE', 'S03-DOT-LIVE-RENEW'], operands=keys,
                     traces=['TF', 'TT'], decisions=[False, True],
                     non_target_proof='One connection and one pool entry per run. Every last-use comparison is true. '
                     'All control age evaluations are true. The age case has one false age evaluation, which removes '
                     'the entry and closes its socket without replacement. This identifies the final reaper invocation; '
                     'the opened instant is fixed and its age cannot decrease.'),
    }
