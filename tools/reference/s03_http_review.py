"""Validate HTTP ingress evidence and attribute its supplementary decisions."""

import json

from compare_policy_lists import require
from compare_resolver_validation import same_record
from s03_http_cases import CASES, expected, inputs
from s03_linked_counters import selected
from verify_s03_matrix import sha, validate_profile_counts


def validate(root, base, extensions, report, reports, linked):
    package = json.loads((root / 'evidence/s01/current/linux-package.json').read_bytes())
    require(report['binary_sha256'] == base['binary_sha256'] and report['ordinary_sha256'] == package['builds'][0]['daemon']
            and report['map_sha256'] == sha(root / 'evidence/s03/current/map.json')
            and report['extensions_sha256'] == sha(root / 'evidence/s03/current/transport-extensions.json')
            and report['inputs'] == inputs(root) and report['h2'] == '4.3.0' and report['aioquic'] == '1.3.0',
            'S03 HTTP boundary inputs differ')
    validate_profile_counts(report, base, CASES, expected)
    extra = dict(trials=[{case: dict(**{k: v for k, v in row.items() if k != 'counts'}, counts=row['extensions'])
                        for case, row in trial.items()} for trial in report['trials']])
    validate_profile_counts(extra, extensions, CASES, expected)
    used = {row['profile_sha256'] for old in reports.values() for trial in old['trials'] for row in trial.values()}
    symbols = selected(base), selected(extensions)
    new = {}
    for trial in report['trials']:
        for row in trial.values():
            digest = row['profile_sha256']
            require(digest not in used and digest not in new, 'S03 HTTP profile reused')
            require(same_record(row['ordinary'], row['outcome']), 'S03 ordinary HTTP result differs')
            new[digest] = row['extensions']
            for names, counts, inventory in zip(symbols, (row['counts'], row['extensions']),
                                                 (linked['symbols'], extensions['linked']['symbols']), strict=True):
                for ref, keys in names.items():
                    require(inventory[ref]['blocks'] or not counts.keys() & set(keys),
                            'S03 HTTP counterless symbol received counts')
                    if ref in symbols[0] and ref in symbols[1]:
                        require(row['counts'].get(symbols[0][ref][0], [0, 0, 0])[2]
                                == row['extensions'].get(symbols[1][ref][0], [0, 0, 0])[2],
                                'S03 HTTP shared function count differs')
    first, second = report['trials']
    for case in CASES:
        require(same_record(first[case]['counts'], second[case]['counts'])
                and same_record(first[case]['extensions'], second[case]['extensions']),
                f'S03 HTTP {case} repeated counts differ')
    require(len(new) == 2 * len(CASES), 'S03 HTTP profile set differs')
    return new


def pairs(base, report):
    result = {}

    def add(key, left, right, proof):
        site, instance = map(int, key.split('.'))
        require(len(base['sites'][site]['occurrences']) > instance, 'S03 HTTP occurrence missing')
        for trial in report['trials']:
            require(trial[left]['extensions'].get(key) == [0, 1, 1]
                    and trial[right]['extensions'].get(key) == [1, 0, 1],
                    f'S03 HTTP {key} singleton invocation differs')
        result[key] = dict(cases=['S03-HTTP-' + c.upper().replace('/', '-') for c in (left, right)],
                           operands=[key], traces=['F', 'T'], decisions=[False, True], non_target_proof=proof)

    add('0.0', 'h3/get-port', 'h3/get', 'One URI authority. An explicit port versus the implicit HTTPS port.')
    for j, proto in enumerate(('h2', 'h3')):
        for index, left, right, proof in (
            (1, 'get', 'wrong-path', 'Same encoded DNS question. Only the URI path changes.'),
            (2, 'get', 'duplicate', 'One DNS parameter versus two identical DNS parameters.'),
            (3, 'get', 'encoded-limit', 'One encoded DNS parameter. Its text crosses the encoded-size limit.'),
            (4, 'post', 'wrong-type', 'Same complete POST body. Only its media type changes.'),
        ):
            add(f'{index}.{j}', f'{proto}/{left}', f'{proto}/{right}', proof)
    add('5.0', 'h2/post', 'h2/post-declared', 'Same complete POST body, with and without its declared length.')
    add('7.0', 'h3/get-maximum', 'h3/decoded-limit', 'One decoded DNS message at the 4096-byte bound versus 4097 bytes.')
    add('8.0', 'h2/get', 'h2/get-body', 'First GET body poll, absent versus a nonempty chunk.')
    add('9.0', 'h2/get-empty-data', 'h2/get-body', 'One GET body chunk, empty versus nonempty.')
    add('10.0', 'h2/post-empty', 'h2/post-limit', 'First POST body poll. Empty stream versus one oversized chunk, which exits before another poll.')
    add('11.0', 'h2/post', 'h2/post-limit', 'One body chunk, 30 versus 4097 bytes with no Content-Length.')
    add('14.0', 'h3/get', 'h3/method', 'One response, status 200 versus 405. Only 405 adds Allow.')
    add('18.0', 'h2/reset-write', 'h2/get',
        'First write-capacity result. A zero-window stream is cancelled after headers, then a PING '
        'acknowledgment confirms driver progress. The control grants capacity.')
    return result
