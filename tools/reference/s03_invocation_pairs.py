"""Attribute homogeneous counts only inside a bounded synchronous source region."""

import json
import re

from compare_policy_lists import require
from s03_option_patterns import validate as validate_options
from s03_pattern_syntax import simple_some_shape


DEFINITIONS = (
    ('320.0', 'FORWARD-CACHE-ECS-PRESENCE', 'cache_lookup_address', 'value',
     ('deadlines', 'tcp/expired'), ('matrix', 'peer-v4'),
     'The ECS query has an explicit Option<EcsOption>; the plain query has None. The first cache-address lookup in each case is an actual invocation, and every invocation has the same observed presence verdict.'),
    ('333.0', 'WIRE-ECS-EDNS', 'ecs_option', 'reference',
     ('sections', 'diagnostic-only'), ('matrix', 'peer-v4'),
     'The diagnostic-only exchanges retain EDNS; both sides of the plain exchanges omit it. The selected guard matches Option<&Edns>. All calls have the same verdict, including the first actual call in each case.'),
    ('372.0', 'WIRE-EDE-MALFORMED-PRESENCE', 'discard_malformed_response_ede', 'reference',
     ('sections', 'diagnostic-only'), ('matrix', 'peer-v4'),
     'The diagnostic-only exchange and client negotiate EDNS; the plain exchange omits it. The guard matches Option<&mut Edns> before the retain callback, whose separate obligations receive no credit.'),
    ('398.0', 'WIRE-RECURSIVE-EDNS-LIMIT', 'shape_recursive_response', 'reference',
     ('sections', 'diagnostic-only'), ('matrix', 'peer-v4'),
     'The successful diagnostic-only response retains EDNS and the plain response omits it. The final Option<&mut Edns> check occurs at most once in each synchronous shaping call; all entries reach it with the same verdict.'),
)


def contains(outer, inner):
    return outer[0] <= inner[0] < inner[1] <= outer[1]


def source_bound(root, source, crosswalk, known, key):
    definition, = [row for row in DEFINITIONS if row[0] == key]
    _, _, name, representation, *_ = definition
    site, occurrence = known[key]
    require(re.search(rf'{len(name)}{name}$', occurrence['compiled_occurrence']) is not None,
            'S03 homogeneous compiled function owner differs')
    span = [site['line'], site['column'], occurrence['end_line'], occurrence['end_column']]
    branch, = [row for row in crosswalk['sites'] if row['path'] == site['path'] and row['span'] == span]
    require(len(branch['condition_patterns']) == 1 and not branch['boolean_nodes']
            and not branch['opaque_macros'], 'S03 homogeneous guard lacks an exact nonopaque pattern')
    records = source['files'][site['path']]['records']
    pattern, = [row for row in records if row['id'] == branch['condition_patterns'][0]]
    require(simple_some_shape(pattern['detail']['shape']), 'S03 homogeneous guard lacks a simple Some shape')
    target = pattern['location']['bytes']
    text = (root / site['path']).read_bytes()[target[0]:target[1]]
    require(re.fullmatch(rb'Some\([A-Za-z_][A-Za-z_0-9]*\)', text) is not None,
            'S03 homogeneous pattern is outside the demonstrated Option observer')
    bodies = [row for row in records if row['kind'] == 'function_body'
              and contains(row['location']['bytes'], target)]
    require(bodies, 'S03 homogeneous guard has no containing function body')
    body = min(bodies, key=lambda row: row['location']['bytes'][1]-row['location']['bytes'][0])
    require(body['detail']['name'] == name and body['detail']['asynchronous'] is False,
            'S03 homogeneous function is asynchronous or has different ownership')
    barriers = [row for row in records if row['kind'] in ('repeat_region', 'closure', 'async_block',
                                                         'macro', 'unparsed_expression', 'unparsed_item')
                and contains(row['location']['bytes'], target)]
    require(not barriers, 'S03 homogeneous guard can repeat or has unresolved execution context')
    return dict(function_body=body['id'], function_name=name, body_sha256=body['source_sha256'],
                pattern=pattern['id'], option_representation=representation,
                maximum_evaluations_per_entry=1)


def pair(root, source, crosswalk, known, measurements, reports, definition, case_id):
    key, identity, _, _, left, right, proof = definition
    site, occurrence = known[key]
    require(left != right and site['source_review']['decision_id'] == identity
            and site['source_review']['status'] == 'proposed critical',
            'S03 homogeneous source classification differs')
    bound = source_bound(root, source, crosswalk, known, key)
    endpoints, outcomes = [], []
    for group, case in (left, right):
        observations = []
        for trial, cases in enumerate(reports[group]['trials']):
            digest = cases[case]['profile_sha256']
            counts = measurements['profiles'][digest].get(key)
            require(isinstance(counts, list) and len(counts) == 3
                    and all(type(value) is int and value >= 0 for value in counts)
                    and counts[2] > 0 and counts in ([counts[2], 0, counts[2]], [0, counts[2], counts[2]]),
                    'S03 homogeneous guard needs one same-valued evaluation in every entry')
            condition = bool(counts[0])
            observations.append(dict(trial=trial, profile_sha256=digest, counts=counts,
                                     invocation='first function entry; every entry has the same trace',
                                     states='T' if condition else 'F', decision=condition))
        require(len(observations) == 2 and observations[0]['decision'] is observations[1]['decision'],
                'S03 homogeneous trials disagree')
        outcomes.append(observations[0]['decision'])
        endpoints.append(dict(case_id=case_id(group, case),
                              observations=observations))
    require(len(set(outcomes)) == 2, 'S03 homogeneous target did not change')
    return dict(rule='unique-cause-compatible', decision_id=identity,
                compiled_occurrence=occurrence['compiled_occurrence'], branch_index=occurrence['branch_index'],
                source_bound=bound, source_observer='demonstrated single Option::Some; independent review pending',
                endpoints=endpoints, non_target_proof='This decision has one Option-presence condition. '+proof)


def derive(root, source, crosswalk, known, measurements, reports, case_id):
    read = lambda name: json.loads((root / f'evidence/s03/current/{name}.json').read_bytes())
    validate_options(root, read('map'), read('option-patterns'))
    return {definition[0]: pair(root, source, crosswalk, known, measurements, reports, definition, case_id)
            for definition in DEFINITIONS}
