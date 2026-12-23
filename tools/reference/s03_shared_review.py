"""Reconcile shared-file inventory without claiming measurements or exclusions."""

from collections import Counter
import csv
from io import StringIO
import re

from compare_policy_lists import require
from compare_resolver_validation import same_record
from s03_linked_counters import selected
from s03_scope_audit import MARKERS, scopes
from verify_s03_matrix import sha, slots


ENGINE = 'crates/tdns-engine/src/lib.rs'
REVIEW_TABLE = 'evidence/s03/current/shared-source-review.tsv'
REVIEW_FIELDS = ('path', 'line', 'columns', 'decision_id', 'owner', 'related_scopes',
                 'status', 'decision', 'rationale', 'source_sha256')


def parse_source_review(root, audit, text):
    reader = csv.DictReader(StringIO(text), delimiter='\t')
    require(reader.fieldnames == list(REVIEW_FIELDS), 'S03 source-review table fields differ')
    expected = {(path, span[0], span[1]) for path, spans in audit['outside_ranges'].items()
                if not path.startswith('crates/tdns-transport/') for span in spans}
    paths = {path for path, _, _ in expected}
    digests = {path: sha(root / path) for path in paths}
    result, identities = {}, {}
    scope = r'S(?:0[0-9]|1[0-5])(?:-[A-Z][A-Z0-9-]*)?'
    for row in reader:
        require(set(row) == set(REVIEW_FIELDS) and all(isinstance(value, str) for value in row.values()),
                'S03 source-review row fields differ')
        path = row['path']
        require(path in paths and row['source_sha256'] == digests[path] == audit['source_sha256'][path],
                'S03 source-review snapshot changed')
        require(re.fullmatch('[1-9][0-9]*', row['line'])
                and re.fullmatch('[1-9][0-9]*(?:,[1-9][0-9]*)*', row['columns']),
                'S03 source-review coordinates differ')
        line, columns = int(row['line']), [int(value) for value in row['columns'].split(',')]
        require(columns == sorted(set(columns)), 'S03 source-review columns are not canonical')
        related = row['related_scopes'].split(',') if row['related_scopes'] else []
        require(re.fullmatch('[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+', row['decision_id'])
                and re.fullmatch(scope, row['owner']) and all(re.fullmatch(scope, name) for name in related)
                and related == sorted(set(related)) and row['owner'] not in related
                and row['status'] in ('proposed critical', 'proposed noncritical')
                and row['decision'].strip() and row['rationale'].strip(),
                'S03 source-review responsibility or status differs')
        identity = tuple(row[key] for key in ('path', 'owner', 'related_scopes', 'status', 'decision',
                                              'rationale', 'source_sha256'))
        require(identities.setdefault(row['decision_id'], identity) == identity,
                'S03 source decision ID has conflicting meanings')
        disposition = dict(status=row['status'], decision_id=row['decision_id'], owner=row['owner'],
                           scopes=sorted({row['owner'], *related}), decision=row['decision'],
                           rationale=row['rationale'], pair_status='not reviewed for this inventory')
        for column in columns:
            key = path, line, column
            require(key in expected and key not in result, 'S03 source-review span is missing or duplicated')
            result[key] = disposition
    return result


def source_review(root, audit):
    return parse_source_review(root, audit, (root / REVIEW_TABLE).read_text())


def disposition(review, path, line, column):
    return review.get((path, line, column), dict(status='pending source review'))


def engine_markers(root):
    result = []
    for line, text in enumerate((root / ENGINE).read_text().splitlines(), 1):
        if not scopes(ENGINE, line):
            for match in MARKERS.finditer(text):
                if match.lastgroup:
                    result.append([line, len(text[:match.start()].encode()) + 1, match.lastgroup])
    return result


def inputs(root):
    paths = ('tools/decision-coverage/s03_shared_inventory.py', 'tools/reference/s03_shared_review.py',
             'tools/decision-coverage/s03_reconcile.py', 'tools/reference/s03_linked_counters.py',
             'tools/reference/s03_scope_audit.py', REVIEW_TABLE)
    return {p: sha(root / p) for p in paths}


def totals(data):
    result = Counter(source_spans=len(data['sites']))
    refs = selected(data)
    result['symbols'] = len(refs)
    for site in data['sites']:
        result['file_records'] += site['file_records']
        result['compiled_slots'] += len(site['occurrences'])
        result['folded_records'] += len(site['folded'])
        result['unattributed_file_records'] += site['unattributed_file_records']
        result[site['source_review']['status']] += 1
    result['slots_without_linked_records'] = sum(len(keys) for ref, keys in refs.items()
                                                if not data['linked']['symbols'][ref]['blocks'])
    result['engine_lexical_review_leads'] = len(data['engine_source_review'])
    return dict(result)


def validate(root, base, audit, transport, primary_linked, data):
    require(data['schema'] == 'technitiumdns-rs.s03-shared-inventory.v1'
            and data['review_status'] == 'pending independent review'
            and data['measurement_status'] == 'not replayed; no coverage credit'
            and data['binary_sha256'] == base['binary_sha256']
            and data['scopes_sha256'] == sha(root / 'evidence/s03/current/scopes.json')
            and data['inputs'] == inputs(root), 'S03 shared inventory inputs differ')
    paths = sorted(p for p in audit['outside_ranges'] if not p.startswith('crates/tdns-transport/'))
    expected = [(p, span) for p in paths for span in audit['outside_ranges'][p]]
    require(data['source_sha256'] == {p: sha(root / p) for p in paths}
            and all(data['source_sha256'][p] == audit['source_sha256'][p] for p in paths),
            'S03 shared source changed')
    review = source_review(root, audit)
    used = {(o['compiled_occurrence'], o['branch_index']) for group in (base, transport) for _, o in slots(group).values()}
    folded = set()
    for site, (path, (line, col, end, stop, count)) in zip(data['sites'], expected, strict=True):
        require(all(type(site[k]) is int for k in ('line', 'column', 'end_line', 'end_column', 'file_records'))
                and (site['path'], site['line'], site['column'], site['end_line'], site['end_column'], site['file_records'])
                == (path, line, col, end, stop, count)
                and same_record(site['source_review'], disposition(review, path, line, col)), 'S03 shared span or source disposition differs')
        residual = site['unattributed_file_records']
        require(type(residual) is int and residual >= 0
                and len(site['occurrences']) + len(site['folded']) + residual == count,
                'S03 shared file records do not reconcile')
        for occurrence in site['occurrences']:
            key = occurrence['compiled_occurrence'], occurrence['branch_index']
            require(key not in used and key[0].startswith('_R') and type(key[1]) is int and key[1] >= 0
                    and same_record((occurrence['end_line'], occurrence['end_column']), (end, stop)),
                    'S03 shared compiled occurrence differs')
            used.add(key)
        require(all(name.startswith('_R') for name in site['folded']), 'S03 shared fold lacks a named symbol')
        folded.update(site['folded'])
    require(len(expected) == 670 and not folded.intersection(s for s, _ in used),
            'S03 shared spans or folded symbols differ')
    require(same_record(data['engine_source_review'], engine_markers(root)), 'S03 shared source-review leads differ')
    records = data['linked']
    require(all(records[k] == primary_linked[k] for k in ('profile_records', 'counters')),
            'S03 shared linked arrays differ')
    refs = selected(data)
    require(records['symbols'].keys() == refs.keys(), 'S03 shared linked symbols differ')
    known = {**primary_linked['symbols'], **transport['linked']['symbols']}
    occupied = {i for ref, row in known.items() if ref not in refs
                for first, size in row['blocks'] for i in range(first, first+size)}
    for ref, record in records['symbols'].items():
        require(re.fullmatch('0x[0-9a-f]{16}', record['cfg']) and int(record['cfg'], 16)
                and isinstance(record['blocks'], list), 'S03 shared linked identity differs')
        if ref in known:
            require(same_record(record, known[ref]), 'S03 shared caller symbol changed')
        for first, size in record['blocks']:
            require(type(first) is int and type(size) is int and 0 <= first < first+size <= records['counters']
                    and occupied.isdisjoint(range(first, first+size)), 'S03 shared linked ranges overlap or exceed the array')
            occupied.update(range(first, first+size))
    require(same_record(data['totals'], totals(data)), 'S03 shared inventory totals differ')
    return data['totals']
