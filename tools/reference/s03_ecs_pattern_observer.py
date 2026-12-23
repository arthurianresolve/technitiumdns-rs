"""Validate the bounded x86-64 ECS pattern observer without requiring GDB."""

from collections import Counter
from hashlib import md5
import json
import re

from compare_policy_lists import require
from compare_resolver_validation import same_record
import s03_ecs_options as cases
from s03_invocation_pairs import contains
from verify_s03_matrix import sha, slots


KEY = '334.0'
TAG = '0x8000000000000001'
SIZE = 703
POINTS = {'entry': 0, 'length': 0x4e, 'variant': 0x61, 'return': 0x26f}
FORMULA = dict(operator='and', conditions=[dict(id='length-equals-one', offset=POINTS['length']),
                                         dict(id='subnet-tag', offset=POINTS['variant'])])
REVIEW = 'engineering candidate; independent mapping and observer review pending'
SCOPE = 'one archived x86-64 daemon occurrence; no aggregate pattern closure or release denominator'
PREFIX = (
    (0, 'push %rbp'), (1, 'push %r15'), (3, 'push %r14'), (5, 'push %r13'),
    (7, 'push %r12'), (9, 'push %rbx'), (10, 'sub $0x68,%rsp'),
    (14, 'lock incq counter[0]'), (22, 'mov %rdi,%rbx'),
    (25, 'cmpq $0xffffffffffffffff,0x60(%rsi)'), (30, 'je +0xbd'),
    (36, 'add $0x60,%rsi'), (40, 'mov %rsi,%rdi'), (43, 'call GOT:options'),
    (49, 'lea 0x50(%rsp),%rdi'), (54, 'mov %rax,%rsi'), (57, 'mov $0x7,%edx'),
    (62, 'call GOT:get_all'), (68, 'mov 0x58(%rsp),%r14'), (73, 'mov 0x60(%rsp),%rax'),
    (78, 'cmp $0x1,%rax'), (82, 'jne +0xcd'), (84, 'mov (%r14),%rax'),
    (87, 'movabs $0x8000000000000001,%rcx'), (97, 'cmp %rcx,(%rax)'),
    (100, 'jne +0x23d'), (106, 'lock incq counter[2]'),
)
CALL_SUFFIXES = {'options': '4Edns7options', 'get_all': '3OPT7get_all'}
PATHS = ('tools/reference/s03_ecs_pattern_observer.py',
         'tools/decision-coverage/s03_ecs_pattern_observer.py',
         'tools/decision-coverage/s03_ecs_pattern_gdb.py',
         'tools/decision-coverage/s03_counter_inventory.py',
         'evidence/s03/current/map.json', 'evidence/s03/current/shared-inventory.json',
         'evidence/s03/current/linked.json', 'evidence/s03/current/counters.json',
         'evidence/s03/current/source-syntax.json', 'evidence/s03/current/source-crosswalk.json',
         'evidence/s03/current/ecs-options.json', 'vendor/hickory-proto/src/op/edns.rs')


def inputs(root):
    return {**cases.inputs(root), **{path: sha(root / path) for path in PATHS}}


def source_bound(root, shared, source, crosswalk):
    known = slots(shared)
    site, occurrence = known[KEY]
    require(site['source_review']['decision_id'] == 'WIRE-ECS-OPTION-SHAPE'
            and site['source_review']['status'] == 'proposed critical',
            'S03 hardware observer critical responsibility differs')
    span = [site['line'], site['column'], occurrence['end_line'], occurrence['end_column']]
    branch, = [row for row in crosswalk['sites'] if row['path'] == site['path'] and row['span'] == span]
    require(len(branch['condition_patterns']) == 1 and not branch['boolean_nodes'] and not branch['opaque_macros'],
            'S03 hardware observer lacks its exact pattern root')
    records = source['files'][site['path']]['records']
    pattern, = [row for row in records if row['id'] == branch['condition_patterns'][0]]
    shape = pattern['detail']['shape']
    require(shape['kind'] == 'slice' and len(shape['children']) == 1, 'S03 hardware observer slice shape differs')
    constructor = shape['children'][0]
    require(constructor['kind'] == 'constructor' and constructor['properties']['path']['text'] == 'EdnsOption::Subnet'
            and constructor['properties']['self_type'] is None and len(constructor['children']) == 1
            and constructor['children'][0]['kind'] == 'identifier' and not constructor['children'][0]['children'],
            'S03 hardware observer constructor shape differs')
    target = pattern['location']['bytes']
    require((root / site['path']).read_bytes()[slice(*target)] == b'[EdnsOption::Subnet(subnet)]',
            'S03 hardware observer source pattern differs')
    bodies = [row for row in records if row['kind'] == 'function_body' and contains(row['location']['bytes'], target)]
    require(bodies, 'S03 hardware observer has no function body')
    body = min(bodies, key=lambda row: row['location']['bytes'][1] - row['location']['bytes'][0])
    require(body['detail']['name'] == 'ecs_option' and body['detail']['asynchronous'] is False
            and occurrence['compiled_occurrence'].endswith('10ecs_option'), 'S03 hardware observer function differs')
    require(not any(row['kind'] in ('repeat_region', 'closure', 'async_block', 'macro',
                                    'unparsed_expression', 'unparsed_item')
                    and contains(row['location']['bytes'], target) for row in records),
            'S03 hardware observer pattern may repeat or has unresolved context')
    return dict(function_body=body['id'], body_sha256=body['source_sha256'], pattern=pattern['id'],
                pattern_span=span, constructor=constructor['properties']['path']['text'],
                maximum_pattern_evaluations_per_entry=1)


def mapping_check(shared, mapping):
    _, occurrence = slots(shared)[KEY]
    symbol = occurrence['compiled_occurrence']
    ref = md5(symbol.encode(), usedforsecurity=False).digest()[:8].hex()
    linked = shared['linked']['symbols'][ref]
    require(mapping['symbol'] == symbol and type(mapping['size']) is int and mapping['size'] == SIZE
            and re.fullmatch('[a-f0-9]{64}', mapping['code_sha256'])
            and all(re.fullmatch('[a-f0-9]{64}', mapping[key]) for key in ('layout_sha256', 'disassembly_sha256'))
            and same_record(mapping['prefix'], [list(row) for row in PREFIX])
            and same_record(mapping['points'], POINTS) and same_record(mapping['normal_returns'], [POINTS['return']])
            and same_record(mapping['formula'], FORMULA)
            and mapping['architecture'] == 'elf64-x86-64' and mapping['byte_order'] == 'little'
            and same_record(mapping['linked'], linked) and same_record(linked['blocks'], [[83505, 10]]),
            'S03 hardware observer compiled topology or counter identity differs')
    require(mapping['calls'].keys() == CALL_SUFFIXES.keys(), 'S03 hardware observer call set differs')
    for label, suffix in CALL_SUFFIXES.items():
        call = mapping['calls'][label]
        require(call['symbol'].startswith('_R') and call['symbol'].endswith(suffix)
                and call['relocation'] == 'R_X86_64_RELATIVE'
                and type(call['size']) is int and call['size'] > 0
                and re.fullmatch('[a-f0-9]{64}', call['code_sha256']),
                'S03 hardware observer method relocation differs')
    return [linked['cfg'], 10, 1]


def trace_rows(mapping, trace):
    require(trace['schema'] == 'technitiumdns-rs.s03-ecs-hardware-trace.v1'
            and trace['code_sha256'] == mapping['code_sha256'] and trace['symbol'] == mapping['symbol']
            and same_record(trace['points'], mapping['points'])
            and trace['breakpoint_kind'] == 'hardware' and type(trace['exit']) is int and trace['exit'] == 0
            and trace['architecture'] == 'i386:x86-64'
            and isinstance(trace['events'], list), 'S03 hardware trace identity or completion differs')
    active, completed, seen = {}, {}, set()
    for event in trace['events']:
        require(isinstance(event, dict) and event.get('kind') in POINTS
                and type(event.get('thread')) is int and event['thread'] >= 0
                and type(event.get('invocation')) is int and event['invocation'] >= 1
                and type(event.get('offset')) is int and event['offset'] == POINTS[event['kind']],
                'S03 hardware event identity differs')
        kind, thread, invocation = (event[key] for key in ('kind', 'thread', 'invocation'))
        fields = {'kind', 'thread', 'invocation', 'offset'}
        if kind == 'entry':
            require(thread not in active and invocation == len(seen) + 1 and invocation not in seen,
                    'S03 hardware invocation entry is repeated or nested')
            active[thread] = dict(invocation=invocation, thread=thread)
            seen.add(invocation)
        else:
            require(thread in active and active[thread]['invocation'] == invocation,
                    'S03 hardware event has no matching invocation')
            row = active[thread]
            if kind == 'length':
                fields |= {'length', 'first_tag'}
                require('length' not in row and type(event['length']) is int and 0 <= event['length'] <= 16384
                        and (event['first_tag'] is None if event['length'] == 0 else
                             isinstance(event['first_tag'], str) and re.fullmatch('0x[a-f0-9]{16}', event['first_tag'])),
                        'S03 hardware length or first-element read differs')
                row.update(length=event['length'], first_tag=event['first_tag'], variant=None)
            elif kind == 'variant':
                fields |= {'tag', 'constant'}
                require(row.get('length') == 1 and row['variant'] is None
                        and event['tag'] == row['first_tag'] and event['constant'] == TAG,
                        'S03 hardware variant value, order or occurrence differs')
                row['variant'] = event['tag'] == event['constant']
            else:
                require('length' in row and (row['variant'] is not None) == (row['length'] == 1),
                        'S03 hardware normal return lacks a complete guard trace')
                completed[invocation] = row
                del active[thread]
        require(set(event) == fields, 'S03 hardware event fields differ')
    require(not active and completed.keys() == seen and type(trace['code_checks']) is int
            and trace['code_checks'] == 1 + 2 * len(completed),
            'S03 hardware invocations or runtime code checks are incomplete')
    return [completed[key] for key in sorted(completed)]


def pair(report, invocations):
    endpoints = []
    for case, state in (('single', True), ('duplicate', False)):
        observations = []
        for trial, cases_by_name in enumerate(report['trials']):
            rows = invocations[trial, case]
            require(rows and rows[0]['invocation'] == 1 and rows[0]['first_tag'] == TAG
                    and (rows[0]['length'] == 1) is state
                    and rows[0]['variant'] is (True if state else None),
                    'S03 hardware length pair lacks an observed fixed first tag or actual invocation')
            observations.append(dict(trial=trial, profile_sha256=cases_by_name[case]['profile_sha256'],
                                     invocation=1, thread=rows[0]['thread'], length=rows[0]['length'],
                                     first_tag=rows[0]['first_tag'], states='TT' if state else 'F-',
                                     logical_completion='TT' if state else 'FT', decision=state))
        endpoints.append(dict(case_id='S03-ECS-PATTERN-HARDWARE-' + case.upper(), observations=observations))
    return dict(rule='unique-cause-compatible', condition='slice length equals one',
                compiled_occurrence=report['mapping']['symbol'], comparison_offset=POINTS['length'],
                endpoints=endpoints, review_status=REVIEW,
                non_target_proof='The first complete helper invocation is traced in each case. The first element '
                'has the same independently read tag as the compiled variant constant in both cases. Both '
                'fixed queries contain canonical Subnet options. The duplicate case skips the variant '
                'instruction; its immutable first-element tag is observed at the length instruction. '
                'The source and intervening machine instructions perform no mutation of that element.')


def validate(root, base, shared, source, crosswalk, report):
    package = json.loads((root / 'evidence/s01/current/linux-package.json').read_bytes())
    require(report['schema'] == 'technitiumdns-rs.s03-ecs-pattern-hardware.v1'
            and report['binary_sha256'] == base['binary_sha256']
            and report['ordinary_sha256'] == package['builds'][0]['daemon']
            and report['inputs'] == inputs(root) and report['review_status'] == REVIEW and report['scope_status'] == SCOPE
            and report['aggregate_slot'] == KEY and report['aggregate_pair_credit'] is None
            and report['release_denominator'] is None and report['release_coverage_percent'] is None
            and report['existing_profiles_used_as_child_observations'] == [],
            'S03 hardware observer inputs or scope differ')
    require(same_record(report['source_bound'], source_bound(root, shared, source, crosswalk)),
            'S03 hardware observer source bound differs')
    record = mapping_check(shared, report['mapping'])
    require(report['tools'].keys() == {'gdb', 'objdump', 'llvm-cov', 'llvm-profdata', 'llvm-readobj'},
            'S03 hardware observer tool set differs')
    for tool in report['tools'].values():
        require(tool.keys() == {'sha256', 'version'} and re.fullmatch('[a-f0-9]{64}', tool['sha256'])
                and isinstance(tool['version'], str) and tool['version'].strip(), 'S03 hardware tool identity differs')
    linked = json.loads((root / 'evidence/s03/current/linked.json').read_bytes())
    census = json.loads((root / 'evidence/s03/current/counters.json').read_bytes())
    require(report['tools']['llvm-cov']['sha256'] == base['llvm_cov_sha256']
            and report['tools']['llvm-readobj']['sha256'] == linked['llvm_readobj_sha256']
            and report['tools']['llvm-profdata']['sha256'] == census['llvm_profdata_sha256'],
            'S03 hardware LLVM identity differs')
    known = slots(shared)
    keys = [key for key, (_, item) in known.items() if item['compiled_occurrence'] == report['mapping']['symbol']]
    require(len(report['trials']) == 2, 'S03 hardware observer requires two trials')
    require(len(report['controls']) == 2, 'S03 hardware observer requires two live checksum controls')
    for control in report['controls']:
        require(same_record({key: control[key] for key in ('exit', 'category', 'trace_present', 'profile_present',
                                                          'readiness_seen')},
                            dict(exit=1, category='target helper code bytes changed', trace_present=False,
                                 profile_present=False, readiness_seen=False))
                and all(re.fullmatch('[a-f0-9]{64}', control[key]) for key in ('stdout_sha256', 'stderr_sha256')),
                'S03 hardware observer live checksum control did not reject before application startup')
    profiles, invocations, totals = set(), {}, Counter()
    frozen = json.loads((root / 'evidence/s03/current/ecs-options.json').read_bytes())
    for trial, cases_by_name in enumerate(report['trials']):
        require(cases_by_name.keys() == cases.CASES.keys(), 'S03 hardware observer case set differs')
        for case, row in cases_by_name.items():
            for label in ('outcome', 'control', 'ordinary'):
                require(same_record(row[label], cases.expected(case)), 'S03 hardware application or control differs')
            require(row['debugger'] == dict(exit=0, stderr='') and type(row['debugger']['exit']) is int,
                    'S03 hardware debugger did not complete cleanly')
            for digest in (row['profile_sha256'], row['control_profile_sha256']):
                require(re.fullmatch('[a-f0-9]{64}', digest) and digest not in profiles,
                        'S03 hardware profile reused or invalid')
                profiles.add(digest)
            for label in ('counts', 'control_counts'):
                require(row[label].keys() == set(keys)
                        and all(isinstance(value, list) and len(value) == 3
                                and all(type(n) is int and n >= 0 for n in value) for value in row[label].values()),
                        'S03 hardware helper count layout differs')
            require(same_record(row['record'], record) and same_record(row['control_record'], record)
                    and same_record(row['counts'], row['control_counts'])
                    and same_record(row['counts'], {key: frozen['trials'][trial][case]['shared'].get(key, [0, 0, 0])
                                                    for key in keys}),
                    'S03 hardware observer and untraced controls have different helper observations')
            rows = trace_rows(report['mapping'], row['trace'])
            require(row['trace']['observer_sha256'] == report['inputs']['tools/decision-coverage/s03_ecs_pattern_gdb.py'],
                    'S03 hardware trace observer source differs')
            invocations[trial, case] = rows
            wanted = dict(empty=(14, 0), single=(15, 1), duplicate=(2, 2), surplus=(0, None))[case]
            require(len(rows) == wanted[0] and all(item['length'] == wanted[1] for item in rows)
                    and all(item['first_tag'] == (None if item['length'] == 0 else TAG) for item in rows),
                    'S03 hardware trace differs from its fixed wire input')
            n = len(rows)
            success = sum(item['variant'] is True for item in rows)
            empty = sum(item['length'] == 0 for item in rows)
            duplicate = sum(item['length'] > 1 for item in rows)
            require(all(value[2] == n for value in row['counts'].values())
                    and row['counts']['333.0'] == [n, 0, n]
                    and row['counts'][KEY] == [success, n - success, n]
                    and row['counts']['335.0'] == [empty, n - success - empty, n]
                    and row['counts']['336.0'] == [duplicate, n - success - empty - duplicate, n],
                    'S03 hardware invocation trace and source counters disagree')
            totals.update(entries=n, normal_returns=n, length_true=sum(item['length'] == 1 for item in rows),
                          length_false=sum(item['length'] != 1 for item in rows),
                          variant_true=success, variant_false=sum(item['variant'] is False for item in rows),
                          variant_skipped=sum(item['variant'] is None for item in rows))
    require(same_record(report['totals'], dict(totals)) and totals['variant_false'] == 0,
            'S03 hardware totals or unobserved variant outcome differ')
    require(same_record(report['length_pair'], pair(report, invocations))
            and report['variant_status'] == 'missing false; typed construction and observer false-edge review remain open',
            'S03 hardware length pair or remaining variant obligation differs')
    return dict(totals)
