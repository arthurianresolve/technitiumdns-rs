"""Bound the EDE length pairs to observed retain invocations and code copies."""

from collections import Counter
from hashlib import md5
import json
import re

from s03_ede_options import CASES, RETAINED, expected
from s03_ecs_construction import same
from verify_s03_matrix import sha, slots

POINTS = {'entry': 0, 'prefix': 84, 'compact': 296, 'return': 508}
CODE = 'f07abce0c76b6de4e86baa22b8ddab68637522b0796601a6dddaea4240ff4158'
REVIEW = 'pending independent instruction, observer and pair review'
SCOPE = 'two mapped EDE retain-loop copies in the archived default Linux daemon'
FORMULA = '!(key_unknown && key_code_15) || !(option_unknown && option_code_15 && length_lt_2)'
KEY = '375.0'
PREFIX = [[84, 'lock incq counter[0]'], [92, 'cmpw $0xd,-0x28(%r15)'], [98, 'mov %rax,%rdx'],
          [101, 'jne +0x40'], [103, 'cmpw $0xf,-0x26(%r15)'], [109, 'mov %rax,%rdx'],
          [112, 'jne +0x40'], [114, 'cmpq $0x0,-0x20(%r15)'], [119, 'mov %rcx,%rdx'],
          [122, 'js +0x40'], [124, 'cmpw $0xf,-0x8(%r15)'], [130, 'mov %rcx,%rdx'],
          [133, 'jne +0x40'], [135, 'lock incq counter[3]'], [143, 'mov -0x10(%r15),%rdx'],
          [147, 'xor %esi,%esi'], [149, 'cmp $0x2,%rdx'], [153, 'setb %sil'],
          [157, 'shl $0x4,%esi'], [160, 'lock incq 0x10(%rsi,%r12,1)'],
          [166, 'cmp $0x2,%rdx'], [170, 'jae +0x44']]
COMPACT = [[296, 'lock incq counter[0]'], [304, 'cmpw $0xd,(%r15)'], [309, 'mov %r13,%rcx'],
           [312, 'jne +0xf3'], [314, 'cmpw $0xf,0x2(%r15)'], [320, 'mov %r13,%rcx'],
           [323, 'jne +0xf3'], [325, 'cmpq $0x0,0x8(%r15)'], [330, 'mov %rdi,%rcx'],
           [333, 'js +0xf3'], [335, 'cmpw $0xf,0x20(%r15)'], [341, 'mov %rdi,%rcx'],
           [344, 'jne +0xf3'], [346, 'lock incq counter[3]'], [354, 'mov 0x18(%r15),%rcx'],
           [358, 'xor %edx,%edx'], [360, 'cmp $0x2,%rcx'], [364, 'setb %dl'],
           [367, 'shl $0x4,%edx'], [370, 'lock incq 0x10(%rdx,%r12,1)'],
           [376, 'cmp $0x1,%rcx'], [380, 'ja +0xf7']]


def require(value, message):
    if not value:
        raise ValueError('EDE observer ' + message)


def inputs(root):
    paths = ('tools/decision-coverage/s03_ede_observer.py', 'tools/decision-coverage/s03_ede_gdb.py',
             'tools/reference/s03_ede_observer.py', 'tools/reference/s03_ede_options.py',
             'tools/reference/s03_ecs_options.py', 'tools/reference/s03_ecs_construction.py',
             'tools/decision-coverage/s03_ecs_pattern_observer.py',
             'tools/decision-coverage/s03_daemon_loopback_policy.py',
             'tools/decision-coverage/s03_counter_inventory.py', 'tools/decision-coverage/s03_matrix.py',
             'tools/reference/verify_s03_matrix.py', 'crates/tdns-wire/src/datagram.rs',
             'crates/tdns-resolver/src/lib.rs', 'vendor/hickory-proto/src/rr/rdata/opt.rs',
             *(f'evidence/s03/current/{name}.json' for name in
               ('map', 'shared-inventory', 'transport-extensions', 'source-syntax', 'source-crosswalk')))
    return {path: sha(root / path) for path in paths}


def source_bound(root, shared, source, crosswalk):
    known = slots(shared)
    source_path = 'crates/tdns-wire/src/datagram.rs'
    records = source['files'][source_path]['records']
    names = {'body': ('function_body', [15768, 16070]), 'closure': ('closure', [15867, 16052]),
             'expression': ('boolean_value', [15902, 16038]), 'macro': ('macro', [15973, 16038])}
    result = {}
    data = (root / source_path).read_bytes()
    for label, (kind, span) in names.items():
        item, = [row for row in records if row['kind'] == kind and row['location']['bytes'] == span]
        require(sha_bytes(data[slice(*span)]) == item['source_sha256'], 'source record changed')
        result[label] = dict(id=item['id'], location=item['location'], source_sha256=item['source_sha256'])
    require(data[15973:16038] == b'matches!(option, EdnsOption::Unknown(15, data) if data.len() < 2)',
            'macro source changed')
    for key, span in (('373.0', [463, 17, 463, 63]), ('374.0', [464, 24, 464, 90]),
                      ('375.0', [464, 75, 464, 89])):
        site, occurrence = known[key]
        require(site['path'] == source_path
                and [site['line'], site['column'], occurrence['end_line'], occurrence['end_column']] == span
                and site['source_review']['scopes'] == ['S03-EGRESS', 'S05']
                and site['source_review']['status'] == 'proposed critical', 'source or ownership changed')
        matches = [row for row in crosswalk['sites'] if row['path'] == source_path and row['span'] == span]
        require(len(matches) == 1, 'source crosswalk missing or ambiguous')
    require(len({known[key][1]['compiled_occurrence'] for key in ('373.0', '374.0', KEY)}) == 1,
            'compiled callback identities differ')
    return dict(**result, path=source_path, guard_span=[464, 75, 464, 89], guard='data.len() < 2',
                formula=FORMULA, macro_status='standard matches model; parser did not expand the macro',
                attribution='ordered callback entries observed within complete retain invocations')


def sha_bytes(data):
    from hashlib import sha256
    return sha256(data).hexdigest()


def mapping_check(shared, mapping):
    closure = slots(shared)[KEY][1]['compiled_occurrence']
    ref = md5(closure.encode(), usedforsecurity=False).digest()[:8].hex()
    require(mapping['closure_symbol'] == closure and mapping['symbol'].endswith('0EB2d_')
            and '6retain' in mapping['symbol'] and '30discard_malformed_response_ede' in mapping['symbol']
            and mapping['address'] == 16380464 and type(mapping['address']) is int
            and mapping['size'] == 509 and type(mapping['size']) is int
            and mapping['code_sha256'] == CODE and same(mapping['points'], POINTS)
            and same(mapping['linked'], shared['linked']['symbols'][ref])
            and same(mapping['copies'], dict(prefix=PREFIX, compact=COMPACT)), 'instruction mapping differs')
    for field in ('layout_sha256', 'disassembly_sha256'):
        require(isinstance(mapping[field], str) and re.fullmatch('[a-f0-9]{64}', mapping[field]), 'invalid mapping digest')


def wire_options(data):
    rows = []
    while data:
        code, size = int.from_bytes(data[:2], 'big'), int.from_bytes(data[2:4], 'big')
        payload, data = data[4:4 + size], data[4 + size:]
        rows.append(dict(key_tag=13, key_code=code, unknown=True, option_code=code, payload=payload.hex()))
    return rows


def value(row):
    require(set(row) == {'key_tag', 'key_code', 'unknown', 'capacity', 'option_code', 'payload'}
            and type(row['key_tag']) is int and type(row['key_code']) is int
            and type(row['unknown']) is bool and type(row['option_code']) is int
            and row['unknown'] and isinstance(row['capacity'], str)
            and re.fullmatch('0x[0-9a-f]{16}', row['capacity'])
            and isinstance(row['payload'], str) and re.fullmatch('(?:[0-9a-f]{2}){0,16}', row['payload']),
            'invalid tuple observation')
    require(len(bytes.fromhex(row['payload'])) <= int(row['capacity'], 16) <= 64, 'invalid tuple capacity')
    return {key: item for key, item in row.items() if key != 'capacity'}


def predicate(row):
    key = row['key_tag'] == 13 and row['key_code'] == 15
    option = row['unknown'] and row['option_code'] == 15
    length = len(bytes.fromhex(row['payload'])) < 2
    return dict(states=('TT' if key else 'TF') + (('TT' + ('T' if length else 'F')) if key else '---'),
                decision=not key or not (option and length), length=length if key and option else None)


def trace_rows(mapping, trace, observer_sha, case):
    require(trace['schema'] == 'technitiumdns-rs.s03-ede-hardware-trace.v1'
            and trace['symbol'] == mapping['symbol'] and trace['code_sha256'] == CODE
            and trace['observer_sha256'] == observer_sha and same(trace['points'], POINTS)
            and trace['breakpoint_kind'] == 'hardware' and type(trace['exit']) is int and trace['exit'] == 0,
            'trace identity or exit differs')
    active, callbacks, invocations = {}, [], []
    for event in trace['events']:
        kind, thread, invocation = event['kind'], event['thread'], event['invocation']
        require(kind in POINTS and type(thread) is int and thread == 0 and type(invocation) is int
                and type(event['offset']) is int and event['offset'] == POINTS[kind], 'event identity differs')
        if kind == 'entry':
            require(thread not in active and invocation == len(invocations) + 1, 'nested or reordered retain entry')
            inputs_seen = event['options']
            expected_options = wire_options(CASES[case] if invocation == 1 else RETAINED[case])
            require(invocation <= 2 and same([value(row) for row in inputs_seen], expected_options), 'entry differs from fixed wire input')
            active[thread] = dict(invocation=invocation, options=inputs_seen, cursor=0, removed=False)
            invocations.append(invocation)
        else:
            require(thread in active and active[thread]['invocation'] == invocation, 'event has no retain invocation')
            state = active[thread]
            if kind == 'return':
                require(state['cursor'] == len(state['options']), 'missing callback entry')
                retained = [row for row in state['options'] if predicate(row)['decision']]
                require(same(event['options'], retained), 'retained state differs')
                del active[thread]
            else:
                index = event['input_index']
                require(type(index) is int and index == state['cursor'] < len(state['options'])
                        and same(event['option'], state['options'][index]), 'callback tuple or ordering differs')
                require(kind == ('compact' if state['removed'] else 'prefix'), 'wrong compiled copy attribution')
                measured = predicate(event['option'])
                callbacks.append(dict(invocation=invocation, input_index=index, copy=kind, **measured))
                state['cursor'] += 1
                state['removed'] |= not measured['decision']
    require(not active and invocations == [1, 2] and type(trace['code_checks']) is int
            and trace['code_checks'] == 1 + 2 * len(invocations), 'incomplete retain trace or code checks')
    return callbacks


def counts(callbacks):
    n = len(callbacks)
    a = sum(row['states'][1] == 'F' for row in callbacks)
    macro_true = sum(row['states'][1] == 'T' and row['decision'] for row in callbacks)
    short = sum(row['length'] is True for row in callbacks)
    long = sum(row['length'] is False for row in callbacks)
    return {'373.0': [a, n - a, n], '374.0': [macro_true, n - a - macro_true, n],
            KEY: [short, long, n]}


def pairs(report, observations):
    result = {}
    for copy, cases, index in (('prefix', ('valid', 'short'), 0), ('compact', ('compact-valid', 'compact-short'), 1)):
        endpoints = []
        for case in cases:
            rows = []
            for trial in range(2):
                row, = [item for item in observations[trial, case]
                        if item['invocation'] == 1 and item['input_index'] == index and item['copy'] == copy]
                require(row['states'][:4] == 'TTTT' and row['length'] is not None, 'pair lacks evaluated fixed non-targets')
                rows.append(dict(trial=trial, profile_sha256=report['trials'][trial][case]['profile_sha256'], **row))
            endpoints.append(dict(case_id='S03-EDE-OPTIONS-' + case.upper(), observations=rows))
        require(all(a['length'] != b['length'] and a['decision'] != b['decision']
                    for a, b in zip(endpoints[0]['observations'], endpoints[1]['observations'], strict=True)),
                'length pair does not change condition and outcome')
        result[copy] = dict(condition='length_lt_2', copy=copy, endpoints=endpoints,
                            non_targets='key Unknown and code 15; option Unknown and code 15; all evaluated true',
                            attribution='first retain invocation; ordered input index ' + str(index))
    return result


def validate(root, base, shared, source, crosswalk, report):
    package = json.loads((root / 'evidence/s01/current/linux-package.json').read_bytes())
    fields = {'schema', 'mapping', 'inputs', 'tools', 'binary_sha256', 'ordinary_sha256', 'review_status',
              'scope_status', 'aggregate_pattern_credit', 'release_denominator', 'release_coverage_percent',
              'previous_profiles_used_as_copy_observations', 'source_bound', 'trials', 'controls', 'totals', 'length_pairs'}
    require(set(report) == fields and report['schema'] == 'technitiumdns-rs.s03-ede-observer.v1'
            and report['binary_sha256'] == base['binary_sha256']
            and report['ordinary_sha256'] == package['builds'][0]['daemon']
            and report['inputs'] == inputs(root) and report['review_status'] == REVIEW and report['scope_status'] == SCOPE
            and report['aggregate_pattern_credit'] is None and report['release_denominator'] is None
            and report['release_coverage_percent'] is None and report['previous_profiles_used_as_copy_observations'] == [],
            'inputs or scope claim differs')
    require(set(report['tools']) == {'gdb', 'objdump', 'llvm-cov', 'llvm-profdata', 'llvm-readobj'}
            and all(isinstance(row['sha256'], str) and re.fullmatch('[a-f0-9]{64}', row['sha256'])
                    and isinstance(row['version'], str) and row['version'] for row in report['tools'].values()),
            'tool identity incomplete')
    require(same(report['source_bound'], source_bound(root, shared, source, crosswalk)), 'source bound differs')
    mapping_check(shared, report['mapping'])
    audit = json.loads((root / 'evidence/s03/current/scopes.json').read_bytes())
    census = json.loads((root / 'evidence/s03/current/counters.json').read_bytes())
    require(report['tools']['llvm-cov']['sha256'] == audit['llvm_cov_sha256']
            and report['tools']['llvm-profdata']['sha256'] == census['llvm_profdata_sha256'], 'LLVM identity differs')
    require(len(report['trials']) == 2, 'missing application trial')
    seen, observations, totals = set(), {}, Counter()
    for trial, cases in enumerate(report['trials']):
        require(set(cases) == set(CASES), 'case set differs')
        for case, row in cases.items():
            for label in ('observed', 'control', 'ordinary'):
                item = row[label]
                require(same(item['outcome'], expected(case)) and type(item['process_exit']) is int
                        and item['process_exit'] == 0, 'application or process control differs')
                digest = item['profile_sha256']
                if label == 'ordinary':
                    require(digest is None and item['trace'] is None, 'ordinary control received coverage')
                else:
                    require(isinstance(digest, str) and re.fullmatch('[a-f0-9]{64}', digest) and digest not in seen,
                            'profile reused or invalid')
                    seen.add(digest)
                    require(same(item['record'], ['0x1aa3faa237de413f', 5, 1]), 'raw record layout differs')
            require(row['profile_sha256'] == row['observed']['profile_sha256']
                    and same(row['outcome'], expected(case)) and row['control']['trace'] is None, 'primary observation differs')
            callbacks = trace_rows(report['mapping'], row['observed']['trace'],
                                   report['inputs']['tools/decision-coverage/s03_ede_gdb.py'], case)
            measured = counts(callbacks)
            require(same(row['observed']['counts'], measured) and same(row['control']['counts'], measured)
                    and same({key: row['shared'].get(key) for key in measured}, measured), 'raw callback counters differ')
            observations[trial, case] = callbacks
            totals.update(retain_entries=2, normal_returns=2, callbacks=len(callbacks),
                          prefix=sum(item['copy'] == 'prefix' for item in callbacks),
                          compact=sum(item['copy'] == 'compact' for item in callbacks),
                          length_true=sum(item['length'] is True for item in callbacks),
                          length_false=sum(item['length'] is False for item in callbacks),
                          length_skipped=sum(item['length'] is None for item in callbacks))
    require(same(report['totals'], dict(totals)) and same(report['length_pairs'], pairs(report, observations)),
            'totals or compiled-copy pairs differ')
    require(len(report['controls']) == 2, 'missing checksum rejection control')
    for row in report['controls']:
        require(type(row['exit']) is int and row['exit'] != 0 and row['category'] == 'target code bytes changed'
                and row['trace_present'] is False and row['profile_present'] is False and row['readiness_seen'] is False,
                'checksum control did not reject before startup')
    return dict(totals)
