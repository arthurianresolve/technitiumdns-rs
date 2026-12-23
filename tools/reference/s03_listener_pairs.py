"""Attribute the fixed QUIC listener loop without extending homogeneous-call rules."""

from hashlib import sha256
import json

from compare_policy_lists import require
from s03_invocation_pairs import contains
from s03_option_patterns import validate as validate_options
from s03_pattern_syntax import simple_some_shape
from s03_stimuli import expected, inputs


KEY = '515.0'
PATH = 'crates/tdnsd/src/dns.rs'
IDENTITY = 'DNS-QUIC-LISTENER'
OBSERVER = 'demonstrated single Option::Some; independent review pending'
# Reviewed exact regions: Config::bind, its [DoH3, DoQ] loop, and Some(addr).
BODY = '1e18f4d679d5fa5f698e96854ba6a4b790fff20b9f73be2ea33be25479849abb'
LOOP = '6d32bd2eb9529710a4a3a463b2c37a479ca66237791164ccc0d47f36f62a4814'
PATTERN = 'b2677314025b1a763f27e5d011d537bb03c439fbbe72f7c243598de0c1d4d902'
CASES = (('dot-good', [0, 2, 1], False), ('doq-good', [1, 1, 1], True))


def source_bound(root, source, crosswalk, known, key):
    require(key == KEY, 'S03 listener loop proof reassigned to another slot')
    site, occurrence = known[key]
    require(site['path'] == PATH and site['source_review']['decision_id'] == IDENTITY
            and site['source_review']['status'] == 'proposed critical'
            and '6Config4bind0' in occurrence['compiled_occurrence'],
            'S03 listener loop compiled owner differs')
    span = [site['line'], site['column'], occurrence['end_line'], occurrence['end_column']]
    branches = [row for row in crosswalk['sites'] if row['path'] == PATH and row['span'] == span]
    require(len(branches) == 1, 'S03 listener loop pattern mapping is ambiguous')
    branch, = branches
    require(len(branch['condition_patterns']) == 1 and not branch['boolean_nodes']
            and not branch['opaque_macros'], 'S03 listener loop lacks an exact nonopaque Option pattern')
    records = source['files'][PATH]['records']
    patterns = [row for row in records if row['id'] == branch['condition_patterns'][0]]
    require(len(patterns) == 1, 'S03 listener loop pattern is missing or ambiguous')
    pattern, = patterns
    require(pattern['kind'] == 'condition_pattern', 'S03 listener loop source is not a condition pattern')
    require(simple_some_shape(pattern['detail']['shape']), 'S03 listener loop lacks a simple Some shape')
    target = pattern['location']['bytes']
    bodies = [row for row in records if row['kind'] == 'function_body'
              and contains(row['location']['bytes'], target)]
    loops = [row for row in records if row['kind'] == 'repeat_region'
             and contains(row['location']['bytes'], target)]
    require(len(bodies) == len(loops) == 1, 'S03 listener loop has missing or repeated execution context')
    body, = bodies
    loop, = loops
    require(body['detail']['name'] == 'bind' and body['detail']['asynchronous'] is True
            and loop['detail']['construct'] == 'for', 'S03 listener loop source ownership differs')
    require(not any(row['kind'] in ('closure', 'async_block', 'macro', 'unparsed_expression', 'unparsed_item')
                    and contains(row['location']['bytes'], target) for row in records),
            'S03 listener loop has unresolved execution context')
    content = (root/PATH).read_bytes()
    for row, digest in ((body, BODY), (loop, LOOP), (pattern, PATTERN)):
        start, stop = row['location']['bytes']
        require(row['source_sha256'] == sha256(content[start:stop]).hexdigest() == digest,
                'S03 listener loop reviewed source region differs')
    return dict(function_body=body['id'], body_sha256=BODY, repeat_region=loop['id'], loop_sha256=LOOP,
                pattern=pattern['id'], pattern_sha256=PATTERN, iterations=2, selected_iteration=1,
                order=['DoH3', 'DoQ'], asynchronous_body=True, synchronous_loop=True)


def derive(root, source, crosswalk, known, measurements, reports, case_id):
    read = lambda name: json.loads((root/f'evidence/s03/current/{name}.json').read_bytes())
    validate_options(root, read('map'), read('option-patterns'))
    bound = source_bound(root, source, crosswalk, known, KEY)
    matrix = reports['matrix']
    require(matrix['inputs'] == inputs(root), 'S03 listener loop stimulus inputs changed')
    observations, profiles = [], set()
    for case, wanted, verdict in CASES:
        trials = []
        require(len(matrix['trials']) == 2, 'S03 listener loop requires both trials')
        for trial, cases in enumerate(matrix['trials']):
            row = cases[case]
            require(row['outcome'] == expected(case)
                    and all(type(row['outcome'][index]) is int for index in (0, 3)),
                    'S03 listener loop application outcome differs')
            require(row['profile_sha256'] not in profiles, 'S03 listener loop profile reused')
            profiles.add(row['profile_sha256'])
            counts = measurements['profiles'][row['profile_sha256']].get(KEY)
            require(counts == wanted and all(type(value) is int for value in counts),
                    'S03 listener loop needs its complete two-iteration count and one body entry')
            trials.append(dict(trial=trial, profile_sha256=row['profile_sha256'], counts=counts,
                               invocation='second iteration (DoQ) in the sole completed listener loop',
                               iteration=1, states='T' if verdict else 'F', decision=verdict))
        observations.append(dict(case_id=case_id('matrix', case), observations=trials))
    _, occurrence = known[KEY]
    return {KEY: dict(rule='unique-cause-compatible', decision_id=IDENTITY,
                      compiled_occurrence=occurrence['compiled_occurrence'], branch_index=occurrence['branch_index'],
                      ordered_loop_bound=bound, source_observer=OBSERVER, endpoints=observations,
                      non_target_proof='This decision has one Option-presence condition. The fixed array visits '
                      'DoH3 then DoQ once, with no await or back edge inside either iteration. The independent '
                      'dot-good and doq-good argument builders both omit DoH3, so the first guard is false. '
                      'Both successful startups record exactly two guard evaluations and one body entry. '
                      'The remaining DoQ guard is therefore false versus true in the second iteration. '
                      'The Some branch binds synchronously and cannot silently skip another iteration.')}
