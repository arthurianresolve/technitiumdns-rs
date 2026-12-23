"""Check supplemental transport locations without changing the six-scope ledger."""

from collections import Counter
import re

from compare_policy_lists import require
from compare_resolver_validation import same_record
from s03_linked_counters import selected
from s03_http_review import validate as validate_http, pairs as http_pairs
from s03_proxy_review import validate as validate_proxy, pairs as proxy_pairs
from s03_http_upstream_review import validate as validate_upstream_http, pairs as upstream_http_pairs
from s03_bind_review import validate as validate_bind, pairs as bind_pairs
from s03_dot_live_review import validate as validate_dot_live, pairs as dot_live_pairs
from verify_s03_matrix import sha, slots


# Zero-based positions in the sorted outside-range export. Retain the
# proposed owners from scopes.json pending independent classification.
RESPONSIBILITIES = (
    (0, 'HTTP authority port'),
    (5, 'HTTP method, path and DNS body admission'),
    (7, 'DNS body size'),
    (12, 'HTTP/2 request framing'),
    (14, 'HTTP response headers'),
    (16, 'DNS response deadline and size'),
    (19, 'HTTP/2 write credit and completion'),
    (23, 'HTTP/3 pending frame and write progress'),
    (24, 'HTTP upstream ALPN'),
    (32, 'HTTP upstream query and authenticated endpoint'),
    (34, 'HTTP/2 driver and stream readiness'),
    (37, 'HTTP upstream body and trailers'),
    (43, 'HTTP upstream status, type, encoding and length'),
    (46, 'HTTP upstream Age syntax and multiplicity'),
    (48, 'HTTP upstream body limits'),
    (50, 'DoT lease idle and age limits'),
    (57, 'Feed URL disclosure and admission'),
    (63, 'Feed revalidation, response size and timestamp'),
    (66, 'Ephemeral listener bind retry'),
    (69, 'Request size and timeout configuration'),
    (76, 'PROXY trust rule normalization and bounds'),
    (79, 'PROXY immediate peer and header admission'),
    (83, 'PROXY version and text address families'),
    (88, 'PROXY binary header and protocol'),
    (91, 'PROXY source address and extensions'),
    (92, 'QUIC concrete listener address'),
)


def check_inventory(root, base, audit, data):
    require(data['binary_sha256'] == base['binary_sha256']
            and data['scopes_sha256'] == sha(root / 'evidence/s03/current/scopes.json')
            and data['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_transport_extensions.py'),
            'supplementary transport inputs differ')
    expected = [(path, span) for path in sorted(audit['proposed_transport_owners'])
                for span in audit['outside_ranges'][path]]
    used = {(o['compiled_occurrence'], o['branch_index']) for _, o in slots(base).values()}
    folded = set()
    for site, (path, (line, col, end, stop, total)) in zip(data['sites'], expected, strict=True):
        require((site['path'], site['line'], site['column']) == (path, line, col)
                and site['occurrences'] and len(site['occurrences']) + int('folded' in site) == total,
                'supplementary transport span differs')
        for slot in site['occurrences']:
            key = slot['compiled_occurrence'], slot['branch_index']
            require(key not in used and key[0].startswith('_R') and type(key[1]) is int and key[1] >= 0
                    and (slot['end_line'], slot['end_column']) == (end, stop), 'supplementary transport slot differs')
            used.add(key)
        if 'folded' in site:
            require(site['folded'].startswith('_R'), 'missing folded transport name')
            folded.add(site['folded'])
    require(len(expected) == 93 and len(slots(data)) == 107 and not folded.intersection(s for s, _ in used),
            'supplementary transport reconciliation differs')


def check_profiles(base, data, reports, linked):
    records = data['linked']
    require(all(records[k] == linked[k] for k in ('profile_records', 'counters')),
            'supplementary linked array differs')
    refs = selected(data)
    require(records['symbols'].keys() == refs.keys(), 'supplementary linked symbol differs')
    missing = set()
    primary = selected(base)
    occupied = {i for ref, row in linked['symbols'].items() if ref not in refs
                for start, size in row['blocks'] for i in range(start, start+size)}
    for ref, keys in refs.items():
        record = records['symbols'][ref]
        require(re.fullmatch('0x[0-9a-f]{16}', record['cfg']) and int(record['cfg'], 16)
                and isinstance(record['blocks'], list), 'supplementary linked record differs')
        if ref in linked['symbols']:
            require(same_record(linked['symbols'][ref], record), 'shared transport symbol differs')
        if not record['blocks']:
            missing.update(keys)
        for start, size in record['blocks']:
            require(type(start) is int and type(size) is int and 0 <= start < start+size <= records['counters']
                    and occupied.isdisjoint(range(start, start+size)), 'supplementary counter range differs')
            occupied.update(range(start, start+size))
    profiles = data['profiles']
    known = slots(data).keys() - missing
    expected = {r['profile_sha256']: r['counts'] for report in reports.values()
                for trial in report['trials'] for r in trial.values()}
    require(profiles.keys() == expected.keys(), 'supplementary transport profile set differs')
    for group, report in reports.items():
        first, second = report['trials']
        for case, row in first.items():
            require(same_record(profiles[row['profile_sha256']], profiles[second[case]['profile_sha256']]),
                    f'supplementary {group}/{case} repeated counts differ')
    for digest, counts in profiles.items():
        require(counts.keys() <= known and all(len(t) == 3 and any(t) and all(type(n) is int and n >= 0 for n in t)
                                               for t in counts.values()), 'supplementary transport counts differ')
        for ref, keys in refs.items():
            entries = {counts.get(k, (0, 0, 0))[2] for k in keys}
            if ref in primary:
                entries.add(expected[digest].get(primary[ref][0], (0, 0, 0))[2])
            require(len(entries) == 1, 'supplementary function entries differ')
    return missing


def singletons(profiles, reports):
    # Each endpoint has one invocation and exactly one evaluation, in
    # both trials. Each application outcome is checked by its original suite.
    pairs = {}

    def add(key, left, right, proof):
        labels = []
        for (group, case), triple in ((left, [0, 1, 1]), (right, [1, 0, 1])):
            for trial in reports[group]['trials']:
                counts = profiles[trial[case]['profile_sha256']]
                require(counts.get(key) == triple, f'supplementary {key} invocation differs')
            prefix = {'streams': 'STREAM', 'admission': 'ADMISSION', 'listeners': 'LISTENER'}[group]
            labels.append(f'S03-{prefix}-' + case.upper().replace('/', '-'))
        pairs[key] = dict(cases=labels, operands=[key], traces=['F', 'T'], decisions=[False, True],
                          non_target_proof=proof)

    add('5.1', ('streams', 'native/h3/small'), ('streams', 'native/h3/post'),
        'Same POST body and media type. Only the second request declares its exact length.')
    empty, post = ('admission', 'native/h3/empty'), ('admission', 'native/h3/post')
    add('6.0', post, empty, 'One undeclared POST body, complete DNS message versus empty body.')
    add('13.0', empty, post, 'One response per POST. Only status 200 selects the DNS media type.')
    for j, mode in enumerate(('native', 'configured')):
        stem = mode + '/proxy-tcp/'
        opened = ('listeners', stem + 'open')
        add(f'78.{j}', opened, ('listeners', stem + 'untrusted'),
            'One loopback connection with no header. Only the immediate peer trust rule changes.')
        add(f'79.{j}', opened, ('streams', stem + 'good'),
            'One trusted connection. EOF before a header versus a complete PROXY TCP4 header.')
    return pairs


def review(root, base, audit, data, reports, linked, http=None, proxy=None, http_upstream=None, bind=None, dot_live=None, proxy_fields=None):
    check_inventory(root, base, audit, data)
    missing = check_profiles(base, data, reports, linked)
    profiles = data['profiles']
    pairs = singletons(profiles, reports)
    if http is not None:
        new = validate_http(root, base, data, http, reports, linked)
        extra = http_pairs(data, http)
        require(not pairs.keys() & extra.keys(), 'duplicate supplementary HTTP pair')
        pairs.update(extra)
        profiles = {**profiles, **new}
        reports = {**reports, 'http': http}
    if proxy is not None:
        new = validate_proxy(root, base, data, proxy, reports, linked)
        extra = proxy_pairs(root, data, proxy, proxy_fields)
        require(not pairs.keys() & extra.keys(), 'duplicate supplementary PROXY pair')
        pairs.update(extra)
        profiles = {**profiles, **new}
        reports = {**reports, 'proxy': proxy}
    if http_upstream is not None:
        new = validate_upstream_http(root, base, data, http_upstream, reports, linked)
        extra = upstream_http_pairs(data, http_upstream)
        require(not pairs.keys() & extra.keys(), 'duplicate supplementary upstream HTTP pair')
        pairs.update(extra)
        profiles = {**profiles, **new}
        reports = {**reports, 'http-upstream': http_upstream}
    if bind is not None:
        new = validate_bind(root, base, data, bind, reports, linked)
        extra = bind_pairs(data, bind)
        require(not pairs.keys() & extra.keys(), 'duplicate supplementary bind pair')
        pairs.update(extra)
        profiles = {**profiles, **new}
        reports = {**reports, 'bind': bind}
    if dot_live is not None:
        new = validate_dot_live(root, base, data, dot_live, reports, linked)
        extra = dot_live_pairs(data, dot_live)
        require(not pairs.keys() & extra.keys(), 'duplicate supplementary DoT liveness pair')
        pairs.update(extra)
        profiles = {**profiles, **new}
        reports = {**reports, 'dot-live': dot_live}
    rows = {}
    totals = Counter()
    for key, (site, _) in slots(data).items():
        index = int(key.split('.')[0])
        owner = audit['proposed_transport_owners'][site['path']]
        responsibility = next(title for last, title in RESPONSIBILITIES if index <= last)
        trials = []
        if key in missing:
            status = 'no linked counter'
        else:
            for n in range(2):
                counts = (profiles[row['profile_sha256']].get(key, [0, 0, 0]) for report in reports.values()
                          for row in report['trials'][n].values())
                trials.append(list(map(sum, zip(*counts, strict=True))))
            if not all(t[2] for t in trials):
                status = 'no function entry'
            elif not all(t[0] + t[1] for t in trials):
                status = 'not evaluated'
            elif not all(t[0] for t in trials):
                status = 'missing true'
            elif not all(t[1] for t in trials):
                status = 'missing false'
            elif key in pairs:
                status = 'candidate pair'
            else:
                status = 'both outcomes without a pair'
        rows[key] = dict(owner=owner, responsibility=responsibility, status=status, trials=trials or None)
        if key in pairs:
            require(status == 'candidate pair', 'supplementary pair lacks measurements')
            rows[key]['pair'] = pairs[key]
        totals[status] += 1
    require(len(pairs) == totals['candidate pair'], 'unresolved supplementary candidate')
    return dict(review_status='pending independent review', totals=dict(totals), slots=rows)
