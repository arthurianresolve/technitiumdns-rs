"""Identify a mixed helper invocation from its sole caller and fixed operands."""

from hashlib import sha256
import json

from compare_policy_lists import require
from compare_resolver_validation import same_record
from s03_boolean import compile_formula, evaluate, flat_operator
from s03_upstream_stimuli import upstream_expected, upstream_inputs
from verify_s03_matrix import slots


KEY = '368.0'
OPERANDS = tuple(f'{index}.0' for index in range(364, 369))
CALLER = '15.1'
IDENTITY = 'WIRE-REPLY-CORRELATION'
HELPER_PATH = 'crates/tdns-wire/src/datagram.rs'
CALLER_PATH = 'crates/tdns-resolver/src/lib.rs'
HELPER_BODY = 'fab04bed0a4897d1d0f1e8db60f8eb90951aa7acb9af65e74e6888377dfed0d9'
CALLER_BODY = '1b2bb415f0c0c0a9af1ec840ec4fdefccd85babde498dda6f57c953cde96546d'
CASES = (('tls/default', True), ('tls/wrong', False))


def contains(outer, inner):
    return tuple(outer[:2]) <= tuple(inner[:2]) and tuple(inner[2:]) <= tuple(outer[2:])


def caller(root):
    primary = json.loads((root/'evidence/s03/current/map.json').read_bytes())
    return slots(primary)[CALLER]


def body_bound(root, source, path, span, name, asynchronous, digest):
    records = source['files'][path]['records']
    bodies = [row for row in records if row['kind'] == 'function_body'
              and contains(row['location']['span'], span)]
    require(len(bodies) == 1, 'S03 correlation proof function body is missing or ambiguous')
    body, = bodies
    require(body['detail']['name'] == name and body['detail']['asynchronous'] is asynchronous,
            'S03 correlation proof function ownership differs')
    start, stop = body['location']['bytes']
    require(body['source_sha256'] == sha256((root/path).read_bytes()[start:stop]).hexdigest() == digest,
            'S03 correlation proof reviewed function body differs')
    barriers = ('repeat_region', 'closure', 'async_block', 'macro', 'unparsed_expression', 'unparsed_item')
    require(not any(row['kind'] in barriers and contains(row['location']['span'], span) for row in records),
            'S03 correlation proof has a repeated or opaque call context')
    return body


def source_bound(root, source, crosswalk, known, key):
    require(key == KEY, 'S03 correlation call proof reassigned to another condition')
    for operand in OPERANDS:
        site, occurrence = known[operand]
        require(site['path'] == HELPER_PATH and site['source_review']['decision_id'] == IDENTITY
                and site['source_review']['status'] == 'proposed critical'
                and occurrence['compiled_occurrence'].endswith('12is_answer_to'),
                'S03 correlation proof helper ownership differs')
    identity, formula = compile_formula(source, crosswalk, known, OPERANDS)
    require(flat_operator(formula) == 'and', 'S03 correlation proof requires the complete helper AND')
    facts = {row['id']: row for row in source['files'][HELPER_PATH]['records']}
    returned = facts[identity]
    require(returned['kind'] == 'boolean_return', 'S03 correlation helper formula is not its return value')
    helper = body_bound(root, source, HELPER_PATH, returned['location']['span'],
                        'is_answer_to', False, HELPER_BODY)
    site, occurrence = caller(root)
    span = [site['line'], site['column'], occurrence['end_line'], occurrence['end_column']]
    require(site['path'] == CALLER_PATH and '12tls_exchange0' in occurrence['compiled_occurrence']
            and occurrence['branch_index'] == 1, 'S03 correlation caller compiled ownership differs')
    owner = body_bound(root, source, CALLER_PATH, span, 'tls_exchange', True, CALLER_BODY)
    branches = [row for row in crosswalk['sites'] if row['path'] == CALLER_PATH and row['span'] == span]
    require(len(branches) == 1 and len(branches[0]['boolean_nodes']) == 1
            and not branches[0]['condition_patterns'] and not branches[0]['opaque_macros'],
            'S03 correlation caller has no exact nonopaque Boolean mapping')
    lines = (root/CALLER_PATH).read_bytes().splitlines()
    require(span[0] == span[2] and lines[span[0]-1][span[1]-1:span[3]-1] == b'result.0.is_answer_to(query)',
            'S03 correlation caller does not directly observe the helper return')
    return dict(helper_body=helper['id'], helper_body_sha256=HELPER_BODY,
                source_fact=identity, source_formula=formula, maximum_evaluations_per_helper_entry=1,
                caller_body=owner['id'], caller_body_sha256=CALLER_BODY, caller_slot=CALLER,
                caller_compiled_occurrence=occurrence['compiled_occurrence'], caller_branch_index=occurrence['branch_index'],
                caller_span=span, caller_evaluations=1)


def derive(root, source, crosswalk, known, measurements, reports, case_id):
    bound = source_bound(root, source, crosswalk, known, KEY)
    report = reports['upstreams']
    require(report['inputs'] == upstream_inputs(root) and len(report['trials']) == 2,
            'S03 correlation call proof capture inputs or trials changed')
    endpoints, profiles = [], set()
    for case, verdict in CASES:
        observations = []
        for trial, cases in enumerate(report['trials']):
            row = cases[case]
            digest = row['profile_sha256']
            require(digest not in profiles and same_record(row['outcome'], upstream_expected(case)),
                    'S03 correlation call proof profile reused or application outcome differs')
            profiles.add(digest)
            observed = row['counts'].get(CALLER)
            require(observed == [int(verdict), int(not verdict), 1]
                    and all(type(value) is int for value in observed),
                    'S03 correlation call proof needs one caller entry and evaluation')
            counts = {key: measurements['profiles'][digest].get(key) for key in OPERANDS}
            require(all(isinstance(value, list) and len(value) == 3
                        and all(type(number) is int and number >= 0 for number in value)
                        for value in counts.values()), 'S03 correlation helper counts are missing or invalid')
            entries = counts[KEY][2]
            require(entries > 0 and all(counts[key] == [entries, 0, entries] for key in OPERANDS[:-1]),
                    'S03 correlation helper non-targets are not true in every entry')
            require(sum(counts[KEY][:2]) == entries and counts[KEY][0 if verdict else 1] > 0,
                    'S03 correlation helper target does not reconcile with the caller return')
            completion = 'TTTT'+('T' if verdict else 'F')
            trace, decision = evaluate(bound['source_formula'], completion)
            require(trace == completion and decision is verdict, 'S03 correlation source result differs from the caller')
            observations.append(dict(trial=trial, profile_sha256=digest, caller_counts=observed, helper_counts=counts,
                                     invocation='sole is_answer_to call at tls_exchange:1859:12',
                                     states=trace, logical_completion=completion, decision=decision))
        endpoints.append(dict(case_id=case_id('upstreams', case), observations=observations))
    _, occurrence = known[KEY]
    return {KEY: dict(rule='unique-cause-compatible', decision_id=IDENTITY,
                      compiled_occurrence=occurrence['compiled_occurrence'], branch_index=occurrence['branch_index'],
                      operands=list(OPERANDS), caller_bound=bound, endpoints=endpoints,
                      non_target_proof='The exact synchronous helper returns only its five-condition AND. Each '
                      'non-target evaluates once per entry and is true in every observed helper entry. The '
                      'sole TLS caller directly records the return of its one helper invocation. A true '
                      'versus false caller result therefore identifies the last question predicate in that '
                      'specific call, even when other helper entries have mixed last-predicate values. '
                      'All five predicates evaluate in that call; no skipped value or ordering among other '
                      'helper calls is inferred.')}
