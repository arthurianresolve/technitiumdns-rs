"""Check a source-bound construction proposal and separate safe-API witnesses.

This checks dossier completeness and observations, not arbitrary Rust semantics.
It grants neither an infeasibility disposition nor daemon coverage.
"""

import csv
from hashlib import sha256
import json
from pathlib import Path
import re
import tomllib


PROBE = 'tools/decision-coverage/ecs-construction-probe'
REVIEW = 'evidence/s03/current/ecs-construction-review.tsv'
OWNERS = ('crates/tdns-wire/src/datagram.rs', 'crates/tdns-wire/src/datagram/ecs_wire.rs',
          'crates/tdns-wire/src/datagram/policy.rs')
STATUS = 'source-supported proposal; independent semantic and infeasibility review pending'
SCOPE = 'safe production Datagram API; default Linux; no daemon coverage transfer'
CLAIM = 'Subnet key implies Subnet option variant for every reachable Datagram EDNS option'
ASSUMPTIONS = [
    'Rust privacy and derived Clone behave as specified',
    'compiler and dependencies preserve memory safety; no unsafe forgery or memory corruption',
    'only source-bound production constructors and mutations are in scope; cfg(test) excluded',
    'source review inventory is complete; semantic judgments require independent review',
]
GAPS = ['334.0 constructor false: proposed infeasible through safe wrapper; review pending',
        '336.0 false: proposed infeasible after failed slice pattern and nonempty list; review pending']
QUERY = ('530101000001000000000001016107666f7277617264076578616d706c650000010001'
         '00002904d000000000000b0008000700011800c00002')
FRESH = ('000001000001000000000001016207666f7277617264076578616d706c650000010001'
         '00002904d0000000000000')
REPLY = '53018180' + QUERY[8:]
ECS = dict(address='192.0.2.0', source_prefix=24, scope_prefix=0)
CASES = ('component/unknown-8', 'component/unknown-15', 'policy/fresh-query', 'policy/transferred-ecs')
CONTROLS = {'private-constructor': ('E0423', 'private_constructor.rs', 6),
            'private-field': ('E0616', 'private_field.rs', 5)}
# These are source-review anchors, not a second Rust parser or executable proof.
ANCHORS = (
    ('wrapper-privacy-and-clone', OWNERS[0], 104, 105),
    ('production-child-modules', OWNERS[0], 17, 18),
    ('test-child-module', OWNERS[0], 1348, 1349),
    ('policy-option-code', OWNERS[2], 12, 12),
    ('message-derived-clone', 'vendor/hickory-proto/src/op/message.rs', 74, 77),
    ('error-new-and-truncate', 'vendor/hickory-proto/src/op/message.rs', 138, 180),
    ('record-to-edns-dispatch', 'vendor/hickory-proto/src/op/message.rs', 423, 494),
    ('edns-clone-and-empty-default', 'vendor/hickory-proto/src/op/edns.rs', 31, 62),
    ('edns-from-record', 'vendor/hickory-proto/src/op/edns.rs', 160, 191),
    ('record-wire-dispatch', 'vendor/hickory-proto/src/rr/record.rs', 281, 375),
    ('rdata-opt-dispatch', 'vendor/hickory-proto/src/rr/record_data.rs', 969, 972),
    ('opt-public-storage-and-key-filter', 'vendor/hickory-proto/src/rr/rdata/opt.rs', 170, 214),
    ('opt-wire-decode', 'vendor/hickory-proto/src/rr/rdata/opt.rs', 264, 337),
    ('edns-code-dispatch', 'vendor/hickory-proto/src/rr/rdata/opt.rs', 425, 444),
    ('option-derived-clone', 'vendor/hickory-proto/src/rr/rdata/opt.rs', 474, 477),
    ('typed-option-conversion', 'vendor/hickory-proto/src/rr/rdata/opt.rs', 529, 540),
    ('option-to-key-conversion', 'vendor/hickory-proto/src/rr/rdata/opt.rs', 557, 566),
)


def require(value, message):
    if not value:
        raise ValueError('ECS construction ' + message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def same(left, right):
    # Do not let numeric Booleans or floats pass as JSON integers.
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def inputs(root):
    paths = {str(p.relative_to(root)) for p in (root / 'crates/tdns-wire/src').rglob('*.rs')}
    paths.update(('Cargo.toml', 'Cargo.lock', 'crates/tdns-wire/Cargo.toml',
                  'vendor/hickory-proto/Cargo.toml', 'evidence/s03/current/source-syntax.json', REVIEW,
                  'tools/reference/s03_ecs_construction.py', 'tools/decision-coverage/s03_ecs_construction.py'))
    paths.update(path for _, path, _, _ in ANCHORS)
    paths.update(str(p.relative_to(root)) for p in (root / PROBE).rglob('*') if p.is_file())
    return {path: digest(root / path) for path in sorted(paths)}


def lock_check(root):
    original = tomllib.loads((root / 'Cargo.lock').read_text())['package']
    selected = tomllib.loads((root / PROBE / 'Cargo.lock').read_text())['package']
    key = lambda row: (row['name'], row['version'], row.get('source'))
    registry = {key(row): row for row in original}

    def edges(row, packages):
        result = set()
        for value in row.get('dependencies', ()):
            parts = value.split()
            matches = [item for item in packages if item['name'] == parts[0]
                       and (len(parts) < 2 or parts[1].startswith('(') or item['version'] == parts[1])
                       and ('(' not in value or item.get('source') == value.split('(', 1)[1].removesuffix(')'))]
            require(len(matches) == 1, 'ambiguous lock dependency')
            result.add(key(matches[0]))
        return result

    extra = []
    seen = set()
    for row in selected:
        identity = key(row)
        require(identity not in seen, 'duplicate probe dependency')
        seen.add(identity)
        if identity not in registry:
            extra.append(row)
        else:
            require(row.get('checksum') == registry[identity].get('checksum'), 'dependency checksum changed')
            # Cargo prunes inactive feature dependencies in the separate workspace.
            require(edges(row, selected) <= edges(registry[identity], original),
                    'dependency edges changed')
    require(extra == [dict(name='tdns-ecs-construction-probe', version='0.0.0',
                           dependencies=['hickory-proto', 'tdns-wire'])], 'unexpected probe-only dependency')
    return dict(root_packages=len(original), probe_packages=len(selected),
                root_versions_sources_checksums_preserved=True, probe_only_packages=[extra[0]['name']])


def source_review(root, source):
    with (root / REVIEW).open(newline='') as stream:
        table = list(csv.DictReader(stream, delimiter='\t'))
    rows = {row['id']: row for row in table}
    require(len(rows) == len(table), 'duplicate review body')
    expected, syntax = [], []
    for path in OWNERS:
        file = source['files'][path]
        data = (root / path).read_bytes()
        require(digest(root / path) == file['source_sha256'], 'source file changed')
        for item in file['records']:
            if item['kind'] not in ('function_body', 'attribute', 'macro'):
                continue
            start, end = item['location']['bytes']
            require(sha256(data[start:end]).hexdigest() == item['source_sha256'], 'source record changed')
            if item['kind'] != 'function_body':
                syntax.append(dict(id=item['id'], kind=item['kind'], location=item['location'],
                                   source_sha256=item['source_sha256'], text=data[start:end].decode()))
                continue
            require(item['id'] in rows, 'missing review body: ' + item['id'])
            row = rows[item['id']]
            require(row.keys() == {'id', 'body_sha256', 'signature_sha256', 'role', 'rationale'}, 'review columns differ')
            a, b = item['detail']['signature']['bytes']
            signature_sha = sha256(data[a:b]).hexdigest()
            require(row['body_sha256'] == item['source_sha256'] and row['signature_sha256'] == signature_sha,
                    'stale review body or signature')
            require(row['role'] in {'read-only', 'non-edns', 'decode', 'empty', 'preserve', 'remove', 'typed-subnet',
                                   'fixed-other-code', 'delegate', 'transfer'} and len(row['rationale']) >= 25,
                    'missing source-review rationale')
            expected.append(dict(**row, name=item['detail']['name'], location=item['location']))
    require(rows.keys() == {row['id'] for row in expected}, 'extra review body')
    anchors = []
    for label, path, first, last in ANCHORS:
        lines = (root / path).read_bytes().splitlines(keepends=True)
        require(0 < first <= last <= len(lines), 'invalid source anchor')
        data = b''.join(lines[first - 1:last])
        anchors.append(dict(id=label, path=path, lines=[first, last], sha256=sha256(data).hexdigest(), text=data.decode()))
    retained = set(source['retained_compiler_inputs'])
    require(set(OWNERS) <= retained and 'crates/tdns-wire/src/datagram/measure.rs' not in retained,
            'production/test compiler boundary changed')
    return dict(bodies=expected, syntax_boundaries=syntax, anchors=anchors,
                production_files=list(OWNERS), test_only_file='crates/tdns-wire/src/datagram/measure.rs',
                proof_status='complete body accounting; semantic claims remain review judgments')


def expected(case):
    if case.startswith('component/'):
        return dict(case=case, component_pattern=False, component_clone_pattern=False,
                    wire_hex=QUERY, ecs=ECS, clone_ecs=ECS)
    return dict(case=case, ecs=None if case == 'policy/fresh-query' else ECS,
                wire_hex=FRESH if case == 'policy/fresh-query' else REPLY)


def diagnostic_control(messages, label, exit_code):
    code, fixture, line = CONTROLS[label]
    errors = [row['message'] for row in messages if row.get('reason') == 'compiler-message'
              and row['message']['level'] == 'error']
    require(type(exit_code) is int and exit_code == 101 and len(errors) == 1,
            'privacy control did not fail with one compiler error')
    error, = errors
    primary = [span for span in error['spans'] if span['is_primary']]
    require(error['code'] is not None and error['code']['code'] == code and len(primary) == 1,
            'wrong privacy diagnostic')
    span, = primary
    expected_path = Path(PROBE) / 'fixtures' / fixture
    observed_path = Path(span['file_name'])
    # Cargo reports these primary spans relative to the explicit probe manifest.
    require(observed_path == Path('fixtures') / fixture
            and span['line_start'] == span['line_end'] == line, 'wrong privacy fixture span')
    return dict(code=code, fixture=str(expected_path), line=line, exit=exit_code,
                error_count=1, primary_span_count=1)


def validate(root, source, report):
    fields = {'schema', 'inputs', 'review_status', 'scope_status', 'proposed_invariant', 'assumptions',
              'remaining_gaps', 'accepted_infeasibility', 'daemon_pair_credit', 'release_denominator',
              'release_coverage_percent', 'source_commit', 'daemon_binary_sha256', 'source_review',
              'lock', 'toolchain', 'probe_binary_sha256', 'checks', 'trials', 'privacy_controls'}
    require(set(report) == fields and report.get('schema') == 'technitiumdns-rs.s03-ecs-construction.v1'
            and report.get('inputs') == inputs(root), 'inputs or schema changed')
    required = dict(review_status=STATUS, scope_status=SCOPE, proposed_invariant=CLAIM,
                    assumptions=ASSUMPTIONS, remaining_gaps=GAPS, accepted_infeasibility=False,
                    daemon_pair_credit=[], release_denominator=None, release_coverage_percent=None,
                    source_commit=source['source_commit'], daemon_binary_sha256=source['binary_sha256'])
    require(same({key: report.get(key) for key in required}, required), 'unsupported closure or scope claim')
    require(same(report['source_review'], source_review(root, source)), 'source review differs')
    require(same(report['lock'], lock_check(root)), 'probe dependency evidence differs')
    toolchain = report['toolchain']
    require(set(toolchain) == {'rustc', 'cargo', 'rustc_sha256', 'cargo_sha256'}
            and toolchain['rustc'].startswith('rustc 1.99.1 ')
            and toolchain['cargo'].startswith('cargo 1.99.1 '), 'MSRV toolchain differs')
    for value in (report['probe_binary_sha256'], toolchain['rustc_sha256'], toolchain['cargo_sha256']):
        require(isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value), 'invalid tool or probe digest')
    require(same(report['checks'], {'locked_build': True, 'format': True, 'strict_clippy': True}), 'missing probe check')
    trials = report['trials']
    require(isinstance(trials, list) and len(trials) == 2, 'missing fresh-process trial')
    for trial in trials:
        require(set(trial) == set(CASES), 'witness case set differs')
        for case, row in trial.items():
            require(same(row, dict(exit=0, stderr='', observation=expected(case))), 'witness assertion differs: ' + case)
    for label, (code, fixture, line) in CONTROLS.items():
        require(same(report['privacy_controls'].get(label),
                     dict(code=code, fixture=PROBE + '/fixtures/' + fixture, line=line, exit=101,
                          error_count=1, primary_span_count=1)), 'privacy control differs')
    require(set(report['privacy_controls']) == set(CONTROLS), 'privacy control set differs')
    return dict(production_bodies=len(report['source_review']['bodies']),
                source_anchors=len(ANCHORS), application_processes=len(trials) * len(CASES),
                privacy_rejections=len(CONTROLS), daemon_pairs_added=0)
