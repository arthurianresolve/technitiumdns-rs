"""Reconcile shared-file inventory without claiming measurements or exclusions."""

from collections import Counter
import re

from compare_policy_lists import require
from compare_resolver_validation import same_record
from s03_linked_counters import selected
from s03_scope_audit import MARKERS, scopes
from verify_s03_matrix import sha, slots


ENGINE = 'crates/tdns-engine/src/lib.rs'
# Proposed responsibility for every exported engine span outside the selected
# ranges. Source review is separate from independent approval and pair evidence.
ENGINE_DECISIONS = {
    175: ('ENGINE-UDP-MINIMUM', 'S03-UDP', 'minimum configured UDP budget', 'Reject a budget below the minimum DNS UDP limit.'),
    254: ('ENGINE-PACKET-ADMISSION', 'S03-EARLY', 'request and signature admission', 'Suppress response packets and unverified signed requests before hooks.'),
    268: ('ENGINE-EDNS-VERSION', 'S03-EARLY', 'EDNS version admission', 'Return BADVERS before authority, blocking and resolver dispatch.'),
    297: ('ENGINE-OPCODE', 'S03-EARLY', 'standard opcode admission', 'Reject unsupported opcodes on the ordinary query route.'),
    300: ('ENGINE-QUESTION-SHAPE', 'S03-EARLY', 'single-question admission', 'Reject missing or multiple questions before route selection.'),
    303: ('ENGINE-QUESTION-CLASS', 'S03-EARLY', 'Internet-class admission', 'Refuse non-IN questions on the ordinary query route.'),
    341: ('ENGINE-LOCAL-ROUTE-SUPPRESSION', 'S04-ROUTE', 'special and locally served route suppression', 'Application forwarding precedence depends on special or locally served names.'),
    360: ('ENGINE-CHILD-AVAILABILITY', 'S03-RECURSE', 'delegation availability', 'Preserve the local referral when no admitted child resolver is available.'),
    383: ('ENGINE-BLOCKING-PRESENCE', 'S04-ALLOW', 'pre-resolution blocking and CNAME policy', 'Blocking and advanced-policy presence select pre-resolution policy and later CNAME checks.'),
    399: ('ENGINE-CHILD-WORK', 'S03-RECURSE', 'delegated versus ordinary work', 'An admitted delegated child must not fall through to ordinary forwarding.'),
    406: ('ENGINE-NATIVE-TARGET', 'S03-RECURSE', 'native forwarding selection', 'A native forwarding target selects an explicitly named route.'),
    407: ('ENGINE-NAMED-ROUTE-ISOLATION', 'S03-RECURSE', 'missing native route isolation', 'A missing named route fails closed rather than using another view or default resolver.'),
    430: ('ENGINE-CNAME-ELIGIBILITY', 'S04-ALLOW', 'CNAME response policy eligibility', 'Only eligible correlated unsigned answers receive CNAME-target policy processing.'),
    432: ('ENGINE-CNAME-QUESTION', 'S04-ALLOW', 'CNAME target query admission', 'Skip a target that cannot form a valid bounded policy question.'),
}



def disposition(path, line):
    if path != ENGINE:
        return dict(status='pending source review')
    decision_id, owner, decision, reason = ENGINE_DECISIONS[line]
    return dict(status='proposed critical', decision_id=decision_id, owner=owner, decision=decision, rationale=reason,
                pair_status='not reviewed for this inventory')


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
             'tools/reference/s03_scope_audit.py')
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
    used = {(o['compiled_occurrence'], o['branch_index']) for group in (base, transport) for _, o in slots(group).values()}
    folded = set()
    for site, (path, (line, col, end, stop, count)) in zip(data['sites'], expected, strict=True):
        require(all(type(site[k]) is int for k in ('line', 'column', 'end_line', 'end_column', 'file_records'))
                and (site['path'], site['line'], site['column'], site['end_line'], site['end_column'], site['file_records'])
                == (path, line, col, end, stop, count)
                and same_record(site['source_review'], disposition(path, line)), 'S03 shared span or source disposition differs')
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
