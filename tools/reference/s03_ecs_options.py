"""Independent ECS wire inputs, application assertions and bounded helper proof."""

import json

from compare_policy_lists import require
from compare_resolver_validation import same_record
from s03_invocation_pairs import contains
from s03_linked_counters import selected
from verify_s03_matrix import sha, slots, validate_profile_counts


QUESTION = bytes.fromhex('016107666f7277617264076578616d706c650000010001')
SUBNET = bytes.fromhex('0008000700011800c00002')
CASES = {'empty': b'', 'single': SUBNET, 'duplicate': SUBNET * 2,
         'surplus': bytes.fromhex('0008000800011800c0000201')}
WINDOW_MS = 300
KEY = '335.0'
OBSERVER = 'source-bounded homogeneous ECS absence guard; independent review pending'
SCOPE = 'controlled UDP ECS option decoding and helper guards; no implicit-pattern condition credit'


def opt(options):
    return bytes.fromhex('00002904d000000000') + len(options).to_bytes(2, 'big') + options


def query(case):
    return bytes.fromhex('530101000001000000000001') + QUESTION + opt(CASES[case])


def peer_reply(case):
    require(case in ('empty', 'single'), 'S03 ECS rejected input has no peer reply')
    return (bytes.fromhex('530181800001000100000001') + QUESTION
            + bytes.fromhex('c00c000100010000003c0004c0000235') + opt(CASES[case]))


def expected(case):
    if case in ('empty', 'single'):
        response = peer_reply(case)
    elif case == 'duplicate':
        response = bytes.fromhex('530181820001000000000001') + QUESTION + opt(b'')
    else:
        require(case == 'surplus', 'S03 ECS unknown case')
        response = bytes.fromhex('530181810000000000000000')
    return dict(response_hex=response.hex(), query_hex=query(case).hex(),
                peer_queries=[query(case).hex()] if case in ('empty', 'single') else [],
                peer_replies=[peer_reply(case).hex()] if case in ('empty', 'single') else [],
                observation_window_ms=WINDOW_MS, reply_source_matches=True, exit=0, stderr='')


def inputs(root):
    return {path: sha(root / path) for path in (
        'tools/decision-coverage/s03_ecs_options.py', 'tools/reference/s03_ecs_options.py',
        'tools/decision-coverage/s03_matrix.py', 'tools/reference/verify_s03_matrix.py',
        'tools/decision-coverage/s03_daemon_loopback_policy.py',
        'crates/tdns-wire/src/datagram.rs', 'crates/tdns-wire/src/datagram/ecs_wire.rs',
        'vendor/hickory-proto/src/rr/rdata/opt.rs')}


def validate(root, base, extensions, linked, shared, report):
    package = json.loads((root / 'evidence/s01/current/linux-package.json').read_bytes())
    require(report['schema'] == 'technitiumdns-rs.s03-ecs-option-trials.v1'
            and report['binary_sha256'] == base['binary_sha256']
            and report['ordinary_sha256'] == package['builds'][0]['daemon']
            and report['inputs'] == inputs(root)
            and report['map_sha256'] == sha(root / 'evidence/s03/current/map.json')
            and report['extensions_sha256'] == sha(root / 'evidence/s03/current/transport-extensions.json')
            and report['shared_sha256'] == sha(root / 'evidence/s03/current/shared-inventory.json')
            and report['review_status'] == 'pending independent review' and report['scope_status'] == SCOPE,
            'S03 ECS option input or scope differs')
    validate_profile_counts(report, base, CASES, expected)
    extra = dict(trials=[{name: dict(row, counts=row['extensions']) for name, row in trial.items()}
                         for trial in report['trials']])
    validate_profile_counts(extra, extensions, CASES, expected)
    for trial in report['trials']:
        for case, row in trial.items():
            require(same_record(row['ordinary'], expected(case)), 'S03 ECS ordinary outcome differs')
            for mapping, field, inventory in ((base, 'counts', linked['symbols']),
                                               (extensions, 'extensions', extensions['linked']['symbols']),
                                               (shared, 'shared', shared['linked']['symbols'])):
                known = slots(mapping)
                require(isinstance(row[field], dict) and row[field].keys() <= known.keys(),
                        'S03 ECS unknown slot measured')
                entries = {}
                for key, counts in row[field].items():
                    require(isinstance(counts, list) and len(counts) == 3 and any(counts)
                            and all(type(value) is int and value >= 0 for value in counts),
                            'S03 ECS invalid counter triple')
                    symbol = known[key][1]['compiled_occurrence']
                    require(entries.setdefault(symbol, counts[2]) == counts[2], 'S03 ECS entry counts differ')
                for key, (_, occurrence) in known.items():
                    count = row[field].get(key, [0, 0, 0])[2]
                    require(entries.setdefault(occurrence['compiled_occurrence'], count) == count,
                            'S03 ECS entered function has a missing slot')
                for ref, keys in selected(mapping).items():
                    require(inventory[ref]['blocks'] or not row[field].keys() & set(keys),
                            'S03 ECS counterless symbol measured')
            # The decoder rejects surplus bytes before constructing a Datagram.
            # Missing triples here mean measured zero in the linked occurrence,
            # not absence of its raw record (checked in shared measurements).
            states = [row['shared'].get(f'{n}.0', [0, 0, 0]) for n in range(333, 337)]
            if case == 'surplus':
                require(states == [[0, 0, 0]] * 4, 'S03 ECS surplus bytes reached the helper')
            elif case in ('empty', 'duplicate'):
                count = states[0][2]
                wanted = ([count, 0, count], [0, count, count],
                          [count, 0, count] if case == 'empty' else [0, count, count],
                          [0, 0, count] if case == 'empty' else [count, 0, count])
                require(count > 0 and same_record(states, list(wanted)),
                        'S03 ECS helper path is not homogeneous')
            else:
                require(states[1][0] > 0, 'S03 ECS valid subnet never matched')
    return 2 * len(CASES)


def source_bound(root, source, crosswalk, known):
    site, occurrence = known[KEY]
    span = [site['line'], site['column'], occurrence['end_line'], occurrence['end_column']]
    branch, = [row for row in crosswalk['sites'] if row['path'] == site['path'] and row['span'] == span]
    require(len(branch['boolean_nodes']) == 1 and not branch['condition_patterns'] and not branch['opaque_macros'],
            'S03 ECS absence guard is not one Boolean source node')
    fact_id = branch['boolean_nodes'][0]['fact']
    records = source['files'][site['path']]['records']
    fact, = [row for row in records if row['id'] == fact_id]
    target = fact['location']['bytes']
    require((root / site['path']).read_bytes()[slice(*target)] == b'options.is_empty()',
            'S03 ECS absence source expression differs')
    bodies = [row for row in records if row['kind'] == 'function_body' and contains(row['location']['bytes'], target)]
    require(bodies, 'S03 ECS absence has no function body')
    body = min(bodies, key=lambda row: row['location']['bytes'][1] - row['location']['bytes'][0])
    require(body['detail']['name'] == 'ecs_option' and body['detail']['asynchronous'] is False
            and occurrence['compiled_occurrence'].endswith('10ecs_option'), 'S03 ECS helper owner differs')
    require(not any(row['kind'] in ('repeat_region', 'closure', 'async_block', 'macro',
                                    'unparsed_expression', 'unparsed_item')
                    and contains(row['location']['bytes'], target) for row in records),
            'S03 ECS absence may repeat or has unresolved context')
    require(len({known[f'{n}.0'][1]['compiled_occurrence'] for n in (333, 334, 335, 336)}) == 1,
            'S03 ECS helper guards have different compiled owners')
    return dict(function_body=body['id'], body_sha256=body['source_sha256'], guard=fact_id,
                maximum_evaluations_per_entry=1, preceding_guards=['333.0', '334.0'])


def pair(root, source, crosswalk, known, measurements, reports, case_id):
    site, occurrence = known[KEY]
    require(site['source_review']['decision_id'] == 'WIRE-ECS-OPTION-ABSENCE'
            and site['source_review']['status'] == 'proposed critical', 'S03 ECS absence classification differs')
    bound, endpoints, profiles = source_bound(root, source, crosswalk, known), [], set()
    require(len(reports['ecs-options']['trials']) == 2, 'S03 ECS pair requires two trials')
    for case, condition in (('duplicate', False), ('empty', True)):
        observations = []
        for trial, cases in enumerate(reports['ecs-options']['trials']):
            row = cases[case]
            require(same_record(row['outcome'], expected(case)), 'S03 ECS pair lacks its application assertions')
            digest = row['profile_sha256']
            require(digest not in profiles, 'S03 ECS pair reuses a profile')
            profiles.add(digest)
            counts = measurements['profiles'][digest]
            n = counts.get(KEY, [0, 0, 0])[2]
            require(n > 0 and counts.get('333.0') == [n, 0, n] and counts.get('334.0') == [0, n, n]
                    and counts.get(KEY) == ([n, 0, n] if condition else [0, n, n]),
                    'S03 ECS pair lacks homogeneous guards in every helper entry')
            observations.append(dict(trial=trial, profile_sha256=digest, invocation='first helper entry',
                                     counts=counts[KEY], condition=condition, decision=condition))
        endpoints.append(dict(case_id=case_id('ecs-options', case), observations=observations))
    return {KEY: dict(rule='unique-cause-compatible', decision_id='WIRE-ECS-OPTION-ABSENCE',
                      compiled_occurrence=occurrence['compiled_occurrence'], branch_index=occurrence['branch_index'],
                      ecs_bound=bound, source_observer=OBSERVER, endpoints=endpoints,
                      non_target_proof='Singleton options.is_empty guard outside repetition. All helper entries '
                      'retain EDNS and fail the preceding slice pattern; every entry reaches this guard once '
                      'with the same value. The first actual helper entry identifies each endpoint. '
                      'This does not qualify the preceding pattern or the following uniqueness guard.')}
