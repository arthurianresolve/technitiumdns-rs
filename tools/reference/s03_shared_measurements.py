"""Validate shared-slot observations; never substitute another compiled copy."""

from collections import Counter
import json
import re

from compare_policy_lists import require
from compare_resolver_validation import same_record
from s03_linked_counters import selected
from verify_s03_matrix import sha, slots


SUPPLEMENTS = ('http', 'proxy', 'http-upstream', 'bind', 'dot-live', 'cli', 'ecs-options', 'ede-options')
REPORT_PATH = 'evidence/s03/current/shared-measurements.json'
INPUTS = ('tools/decision-coverage/s03_shared_measurements.py',
          'tools/reference/s03_shared_measurements.py',
          'tools/decision-coverage/s03_matrix.py',
          'tools/decision-coverage/s03_counter_inventory.py',
          'tools/decision-coverage/s03_daemon_loopback_policy.py',
          'tools/reference/s03_linked_counters.py',
          'tools/reference/verify_s03_matrix.py')


def inputs(root, groups):
    paths = (*INPUTS, *(f'evidence/s03/current/{name}.json' for name in
                       ('map', 'scopes', 'counters', 'shared-inventory', 'transport-extensions', *groups)))
    require(len(paths) == len(set(paths)), 'S03 shared measurement input duplicated')
    return {path: sha(root / path) for path in paths}


def profile_cases(reports):
    result = {}
    for group, report in reports.items():
        require(len(report['trials']) == 2, 'S03 shared measurement requires two trials')
        require(report['trials'][0].keys() == report['trials'][1].keys(),
                'S03 shared measurement case sets differ')
        for trial, cases in enumerate(report['trials']):
            for case, row in cases.items():
                digest = row['profile_sha256']
                require(re.fullmatch('[a-f0-9]{64}', digest) and digest not in result,
                        'S03 shared measurement profile reused or invalid')
                result[digest] = dict(group=group, case=case, trial=trial, row=row)
    return result


def summary(shared, profiles):
    missing = {key for ref, keys in selected(shared).items()
               if not shared['linked']['symbols'][ref]['blocks'] for key in keys}
    result = Counter(source_spans=len(shared['sites']), compiled_slots=len(slots(shared)),
                     profiles=len(profiles), slots_without_linked_records=len(missing))
    for key in slots(shared):
        if key in missing:
            continue
        yes, no, entries = map(sum, zip(*(row.get(key, [0, 0, 0]) for row in profiles.values()), strict=True))
        if yes and no:
            result['both_outcomes'] += 1
        elif yes:
            result['only_true'] += 1
        elif no:
            result['only_false'] += 1
        else:
            result['not_evaluated'] += 1
        result['function_entered_slots'] += bool(entries)
    return dict(result)


def validate(root, base, shared, transport, reports, data):
    require(data['schema'] == 'technitiumdns-rs.s03-shared-measurements.v1'
            and data['review_status'] == 'pending independent review'
            and data['pair_status'] == 'no condition-pair credit'
            and data['binary_sha256'] == base['binary_sha256'] == shared['binary_sha256']
            and data['inputs'] == inputs(root, tuple(reports)),
            'S03 shared measurement inputs differ')
    audit = json.loads((root / 'evidence/s03/current/scopes.json').read_bytes())
    census = json.loads((root / 'evidence/s03/current/counters.json').read_bytes())
    require(data['llvm_cov_sha256'] == audit['llvm_cov_sha256']
            and data['llvm_profdata_sha256'] == census['llvm_profdata_sha256'],
            'S03 shared measurement LLVM identity differs')
    cases = profile_cases(reports)
    require(data['profiles'].keys() == cases.keys(), 'S03 shared measurement profiles differ')
    known, names = slots(shared), selected(shared)
    require(data['records'].keys() == names.keys(), 'S03 shared measurement symbols differ')
    missing = set()
    for ref, keys in names.items():
        record, linked = data['records'][ref], shared['linked']['symbols'][ref]
        if not linked['blocks']:
            require(record is None, 'S03 shared counterless symbol received a record')
            missing.update(keys)
        else:
            require(isinstance(record, list) and len(record) == 3,
                    'S03 shared raw and linked counter layout differ')
            cfg, size, multiplicity = record
            require(cfg == linked['cfg'] and type(size) is int and size > 0
                    and type(multiplicity) is int and multiplicity == len(linked['blocks'])
                    and all(count == size for _, count in linked['blocks']),
                    'S03 shared raw and linked counter layout differ')
    counterparts = {}
    for label, mapping in (('counts', base), ('extensions', transport)):
        for key, (_, occurrence) in slots(mapping).items():
            counterparts.setdefault(occurrence['compiled_occurrence'], []).append((label, key))
    for digest, counts in data['profiles'].items():
        require(isinstance(counts, dict) and counts.keys() <= known.keys()
                and not counts.keys() & missing, 'S03 shared unknown or counterless slot measured')
        require(all(isinstance(row, list) and len(row) == 3 and any(row)
                    and all(type(value) is int and value >= 0 for value in row)
                    for row in counts.values()), 'S03 shared counter triple differs')
        entries = {}
        for key, (_, occurrence) in known.items():
            count = counts.get(key, [0, 0, 0])[2]
            symbol = occurrence['compiled_occurrence']
            require(entries.setdefault(symbol, count) == count, 'S03 shared function count differs')
        origin = cases[digest]
        if origin['group'] == 'ecs-options':
            require(same_record(counts, origin['row']['shared']), 'S03 ECS shared observations differ')
        if origin['group'] == 'ede-options':
            require(same_record(counts, origin['row']['shared']), 'S03 EDE shared observations differ')
        # All original application assertions are checked by the existing
        # primary and supplement verifiers before calling this validator.
        for symbol, count in entries.items():
            for label, key in counterparts.get(symbol, ()):
                previous = origin['row'].get(label)
                if previous is None:
                    require(label == 'extensions', 'S03 shared source report lacks primary counts')
                    previous = transport['profiles'][digest]
                require(previous.get(key, [0, 0, 0])[2] == count,
                        'S03 shared caller function count differs')
    require(same_record(data['totals'], summary(shared, data['profiles'])),
            'S03 shared measurement totals differ')
    return data['totals']
