"""Attribute bind retry pairs to a first or final failed UDP bind."""

from compare_policy_lists import require
import s03_bind_cases as bind
from s03_transport_trials import validate as validate_trials


def validate(root, base, extensions, report, reports, linked):
    require(report['strace'] == 'strace -- version 6.13', 'S03 bind injector version differs')
    return validate_trials(root, base, extensions, report, reports, linked, bind, 'bind')


def pairs(extensions, report):
    keys = ['64.0', '65.0', '66.0']
    symbols = {extensions['sites'][i]['occurrences'][0]['compiled_occurrence'] for i in (64, 65, 66)}
    require(len(symbols) == 1, 'mixed bind retry decision')
    traces = {
        'ephemeral/recovered': [[1, 0, 1]] * 3,
        'fixed/collision': [[0, 1, 1], [0, 0, 1], [0, 0, 1]],
        'ephemeral/denied': [[1, 0, 1], [0, 1, 1], [0, 0, 1]],
        'ephemeral/exhausted': [[16, 0, 1], [16, 0, 1], [15, 1, 1]],
    }
    for trial in report['trials']:
        for case, values in traces.items():
            require([trial[case]['extensions'].get(key) for key in keys] == values,
                    f'S03 bind {case} invocation differs')
    result = {}
    for target, case, vector, proof in (
        (64, 'fixed/collision', 'F--',
         'First failed bind. Only requested port zero changes. Both injected UDP errors are EADDRINUSE '
         'and the unchanged retry budget is 15, even when their pure comparisons are skipped.'),
        (65, 'ephemeral/denied', 'TF-',
         'First failed bind with requested port zero. Only injected errno changes from EACCES to EADDRINUSE. '
         'The unchanged retry budget is 15 when its pure comparison is skipped.'),
        (66, 'ephemeral/exhausted', 'TTF',
         'Compare the sixteenth failure with the recovered control\'s first failure. All failures bind UDP '
         'to the selected TCP port after requesting TCP port zero and return injected EADDRINUSE. '
         'The first 15 true budget evaluations continue; the sole false evaluation exits without a seventeenth attempt.'),
    ):
        result[f'{target}.0'] = dict(
            cases=['S03-BIND-' + c.upper().replace('/', '-') for c in (case, 'ephemeral/recovered')],
            operands=keys, traces=[vector, 'TTT'], decisions=[False, True], non_target_proof=proof)
    return result
