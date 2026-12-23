"""Source-bound EDNS key/value coupling proposal and independent API witnesses.

Body accounting and finite witnesses do not prove arbitrary Rust semantics or
approve an infeasibility disposition. The daemon ledgers receive no credit.
"""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import tomllib

import s03_ecs_construction as construction
from s03_ede_observer import FORMULA, mapping_check, source_bound as ede_source_bound
from s03_ecs_options import QUESTION, opt


PROBE = 'tools/decision-coverage/edns-coherence-probe'
NAME = 'tdns-edns-coherence-probe'
STATUS = 'source-supported key-coherence and feasibility proposals; independent review pending'
SCOPE = 'safe production Datagram API; default Linux; separate std-only MSRV witnesses'
CLAIM = 'every reachable Datagram EDNS tuple key equals EdnsCode::from(&option), including enum identity'
ASSUMPTIONS = [
    'Rust privacy, derived Clone and standard container operations behave as specified',
    'compiler and dependencies preserve memory safety; no unsafe forgery or memory corruption',
    'all source-bound production constructors and mutations are accounted for; cfg(test) excluded',
    'body roles and semantic preservation judgments require independent review',
]
CASES = ('component/key-16-value-15', 'component/key-15-value-16', 'component/key-15-subnet',
         'component/coherent-short', 'component/alias-3', 'component/all-codes', 'api/reply-code-8',
         'api/append-code-8', 'api/reject-short-append', 'api/record-replacement', 'api/padding')
RULES = {
    'read-only': 'no EDNS key or value mutation and no mutable Message escape',
    'non-edns': 'no EDNS key or value mutation',
    'decode': 'canonical wire key and typed conversion, or propagated failure/cleared list',
    'empty': 'preserve prior tuples or create/remove empty EDNS',
    'preserve': 'clone/truncate preserves tuples; fresh replacement is empty',
    'remove': 'retain/removal only deletes complete tuples',
    'typed-subnet': 'OPT::insert derives the key from the typed value',
    'fixed-other-code': 'OPT::insert derives the key from the inserted value; payload codes do not rekey tuples',
    'delegate': 'only documented preserving helpers, headers and record sections are used',
    'transfer': 'only an already-constructed Datagram supplies transferred EDNS',
}
PROPOSALS = [
    dict(site='373.0', obligation='unique-cause pair for non-EDE operand',
         implication='negated macro false implies Unknown(15) short value, hence key Unknown(15) and non-EDE false',
         proposed_status='infeasible under proposed key coherence; independent disposition pending'),
    dict(site='374.0', obligation='option Unknown constructor false after EDE key admission',
         implication='key Unknown(15) implies option Unknown(15, data); constructor cannot be false',
         proposed_status='infeasible under proposed key coherence; independent disposition pending'),
    dict(site='374.0', obligation='option code 15 false after EDE key and constructor admission',
         implication='canonical key Unknown(15) requires Unknown payload code 15',
         proposed_status='infeasible under proposed key coherence; independent disposition pending'),
]
ANCHORS = (
    ('code-enum-and-equality', 'vendor/hickory-proto/src/rr/rdata/opt.rs', 378, 423),
    ('code-to-wire', 'vendor/hickory-proto/src/rr/rdata/opt.rs', 447, 467),
    ('option-payload-serialization', 'vendor/hickory-proto/src/rr/rdata/opt.rs', 516, 525),
)


def require(value, message):
    if not value:
        raise ValueError('EDNS coherence ' + message)


def inputs(root):
    paths = {f'{PROBE}/{suffix}' for suffix in ('Cargo.toml', 'Cargo.lock', 'src/main.rs')}
    paths.update(('tools/reference/s03_edns_coherence.py', 'tools/decision-coverage/s03_edns_coherence.py',
                  'tools/reference/s03_ecs_construction.py', 'tools/decision-coverage/s03_ecs_construction.py',
                  'tools/reference/s03_ede_observer.py', 'tools/reference/s03_ecs_options.py',
                  'evidence/s03/current/ecs-construction.json', 'evidence/s03/current/ede-options.json',
                  'evidence/s03/current/source-syntax.json', 'evidence/s03/current/source-crosswalk.json',
                  'evidence/s03/current/shared-inventory.json'))
    paths.update(path for _, path, _, _ in ANCHORS)
    return {path: construction.digest(root / path) for path in sorted(paths)}


def locks(root):
    prior = construction.lock_check(root)
    old = tomllib.loads((root / construction.PROBE / 'Cargo.lock').read_text())
    selected = tomllib.loads((root / PROBE / 'Cargo.lock').read_text())
    for package in old['package']:
        if package['name'] == 'tdns-ecs-construction-probe':
            package['name'] = NAME
    require(construction.same(old, selected), 'probe graph differs beyond the local package name')
    return dict(reference_probe_lock=prior, new_probe_packages=len(selected['package']),
                probe_only_packages=[NAME], dependency_graph_equal_to_existing_probe=True)


def source_review(root, source, shared, crosswalk):
    prior = json.loads((root / 'evidence/s03/current/ecs-construction.json').read_bytes())
    construction.validate(root, source, prior)
    edns = json.loads((root / 'evidence/s03/current/ede-options.json').read_bytes())
    mapping_check(shared, edns['mapping'])
    bound = ede_source_bound(root, shared, source, crosswalk)
    require(construction.same(bound, edns['source_bound']), 'EDE source binding changed')
    steps = []
    for body in prior['source_review']['bodies']:
        role = body['role']
        require(role in RULES, 'unresolved constructor/mutation role')
        steps.append(dict(id=body['id'], body_sha256=body['body_sha256'], signature_sha256=body['signature_sha256'],
                          role=role, key_preservation_rule=RULES[role], operation_rationale=body['rationale']))
    anchors = []
    for label, path, first, last in ANCHORS:
        lines = (root / path).read_bytes().splitlines(keepends=True)
        data = b''.join(lines[first - 1:last])
        anchors.append(dict(id=label, path=path, lines=[first, last], sha256=sha256(data).hexdigest(), text=data.decode()))
    return dict(steps=steps, role_counts=dict(Counter(row['role'] for row in steps)),
                original_review_sha256=construction.digest(root / construction.REVIEW),
                anchors=anchors, ede_bound=bound, ede_mapping=edns['mapping'], predicate=FORMULA,
                proof_status='complete body accounting; preservation/inverse judgments need independent review',
                subnet_status='key coherence alone does not establish the separate Subnet-variant invariant',
                feature_limit='runtime corpus uses std only; conditional DAU converter agreement is source-supported only')


def wire(code, payload, response=True, answers=b''):
    header = struct.pack('!HHHHHH', 0x5e07, 0x8180 if response else 0x0100, 1, int(bool(answers)), 0, 1)
    option = struct.pack('!HH', code, len(payload)) + payload if code is not None else b''
    return (header + QUESTION + answers + opt(option)).hex()


def expected(case):
    if case == 'component/all-codes':
        return dict(case=case, decoded_codes=65536, conversion_failures=[], decoded_key_mismatches=[],
                    inserted_codes=65536, insert_key_mismatches=[], subnet_variant_countermodels=[8],
                    typed_subnet=1, typed_nsid=1)
    if case == 'api/padding':
        padded = wire(12, bytes(78), response=False)
        return dict(case=case, wire_hex=padded, filtered_hex=padded, ede=[])
    if case.startswith('api/'):
        rejected = case == 'api/reject-short-append'
        answers = bytes.fromhex('c00c000100010000003c0004c0000235') if case == 'api/record-replacement' else b''
        return dict(case=case, before_ede=[] if rejected else ['0008'], after_ede=[] if rejected else ['0008'],
                    error='InvalidMessage' if rejected else None,
                    wire_hex=wire(None, b'') if rejected else wire(15, bytes.fromhex('0008'), answers=answers))
    parameters = {
        'component/key-16-value-15': (16, 15, 'unknown', True, b'\x00', True, False, True, 16, []),
        'component/key-15-value-16': (15, 16, 'unknown', True, b'\x00', False, True, True, None, []),
        'component/key-15-subnet': (15, 8, 'known', False, bytes.fromhex('00011800c00002'), False, True, None, 15,
                                  ['00011800c00002']),
        'component/coherent-short': (15, 15, 'unknown', True, b'\x00', False, False, True, None, []),
        'component/alias-3': (3, 3, 'known', True, bytes.fromhex('000f'), True, True, False, 3, []),
    }
    key, derived, derived_kind, unknown, payload, non_ede, negated, short, retained_code, ede = parameters[case]
    coherent = case == 'component/coherent-short'
    return dict(case=case, component=dict(key=key, key_kind='unknown', derived=derived, derived_kind=derived_kind,
                    coherent=coherent, unknown=unknown, short=short, non_ede=non_ede,
                    negated_macro=negated, retained=non_ede or negated), wire_hex=wire(key, payload),
                before_ede=ede, after_ede=ede, filtered_hex=wire(retained_code, payload))


def validate(root, source, shared, crosswalk, report):
    fields = {'schema', 'inputs', 'review_status', 'scope_status', 'claim', 'assumptions', 'proposals',
              'accepted_infeasibility', 'daemon_pair_credit', 'release_denominator', 'release_coverage_percent',
              'source_commit', 'daemon_binary_sha256', 'source_review', 'lock', 'toolchain', 'probe_binary_sha256',
              'build_features', 'checks', 'trials'}
    require(set(report) == fields and report['schema'] == 'technitiumdns-rs.s03-edns-coherence.v1'
            and report['inputs'] == inputs(root), 'inputs or schema changed')
    required = dict(review_status=STATUS, scope_status=SCOPE, claim=CLAIM, assumptions=ASSUMPTIONS,
                    proposals=PROPOSALS, accepted_infeasibility=False, daemon_pair_credit=[],
                    release_denominator=None, release_coverage_percent=None,
                    source_commit=source['source_commit'], daemon_binary_sha256=source['binary_sha256'])
    require(construction.same({key: report[key] for key in required}, required), 'unsupported closure or scope claim')
    require(construction.same(report['source_review'], source_review(root, source, shared, crosswalk)), 'source review differs')
    require(construction.same(report['lock'], locks(root)), 'dependency evidence differs')
    require(construction.same(report['build_features'], {'hickory_proto': ['std'], 'tdns_wire': []}),
            'probe feature configuration differs')
    toolchain = report['toolchain']
    require(set(toolchain) == {'rustc', 'cargo', 'rustc_sha256', 'cargo_sha256'}
            and toolchain['rustc'].startswith('rustc 1.99.1 ') and toolchain['cargo'].startswith('cargo 1.99.1 '),
            'MSRV toolchain differs')
    for digest in (report['probe_binary_sha256'], toolchain['rustc_sha256'], toolchain['cargo_sha256']):
        require(isinstance(digest, str) and re.fullmatch('[a-f0-9]{64}', digest), 'invalid tool/probe digest')
    require(construction.same(report['checks'], dict(locked_build=True, format=True, strict_clippy=True)), 'probe checks missing')
    require(len(report['trials']) == 2, 'missing fresh-process trial')
    for trial in report['trials']:
        require(set(trial) == set(CASES), 'witness case set differs')
        for case, row in trial.items():
            require(construction.same(row, dict(exit=0, stderr='', observation=expected(case))), 'witness assertion differs: ' + case)
    return dict(production_bodies=len(report['source_review']['steps']), fresh_processes=2 * len(CASES),
                enumeration_processes=2, code_conversions_per_enumeration=65536, unknown_inserts_per_enumeration=65536,
                proposed_dispositions=len(PROPOSALS), daemon_pairs_added=0)
