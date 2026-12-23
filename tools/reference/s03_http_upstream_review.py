"""Attribute upstream HTTP response decisions to their actual invocations."""

from compare_policy_lists import require
import s03_http_upstream_cases as upstream
from s03_transport_trials import validate as validate_trials


def validate(root, base, extensions, report, reports, linked):
    require(report['h2'] == '4.3.0', 'S03 upstream HTTP peer version differs')
    variations = {case: ('36.0', '37.0', '47.0') for case in upstream.LARGE}
    result = validate_trials(root, base, extensions, report, reports, linked, upstream, 'upstream HTTP',
                             varying_extensions=variations)
    for trial in report['trials']:
        for case in upstream.LARGE:
            row = trial[case]['extensions']
            yes, no, calls = row['47.0']
            overflow = int(case.endswith('/oversized-body'))
            require(all(row[k] == [0, 1, 1] for k in ('38.0', '39.0', '40.0', '41.0', '46.0'))
                    and row['44.0'] == row['45.0'] == [0, 0, 1],
                    'S03 upstream body bypassed header admission')
            if overflow:
                require('42.0' not in row and '43.0' not in row, 'EOF body has a declared length')
            else:
                require(row['42.0'] == row['43.0'] == [0, 1, 1], 'maximum declared length differs')
            require(calls >= 1 and yes == overflow and no + yes == calls
                    and row['36.0'] == [calls, 1-overflow, 1] and row['37.0'] == [calls, 0, 1],
                    'S03 upstream HTTP append or frame accounting differs')
            if overflow:
                require('48.0' not in row, 'overflow reached finish_wire')
            else:
                require(row['48.0'] == [0, 1, 1], 'maximum body did not complete')
    return result


def pairs(base, report):
    result = {}

    def add(target, operands, left, a, right, b, proof, mode='single'):
        keys = [f'{i}.0' for i in operands]
        symbols = {base['sites'][i]['occurrences'][0]['compiled_occurrence'] for i in operands}
        require(len(symbols) == 1 and len(a) == len(b) == len(keys), 'mixed upstream HTTP decision')
        position = operands.index(target)
        require({a[position], b[position]} == {'F', 'T'} and all(i == position or x == y or '-' in (x, y)
                for i, (x, y) in enumerate(zip(a, b, strict=True))), 'upstream HTTP target or non-target differs')
        for trial in report['trials']:
            for case, vector in ((left, a), (right, b)):
                for key, state in zip(keys, vector, strict=True):
                    observed = trial[case]['extensions'].get(key)
                    expected = [int(state == 'T'), int(state == 'F'), 1]
                    if mode == 'first-poll' and state == 'T':
                        expected = [1, 1, 1]
                    if mode == 'append':
                        require(observed is not None, 'missing upstream append invocation')
                        yes, no, calls = observed
                        require(calls >= 1 and yes == int(state == 'T') and yes + no == calls and no >= int(state == 'F'),
                                'upstream append invocation differs')
                    else:
                        require(observed == expected, f'upstream HTTP {case}/{key} trace differs')
        outcomes = ['T' in v for v in (a, b)]
        require(outcomes[0] != outcomes[1], 'upstream HTTP decision does not change')
        result[f'{target}.0'] = dict(cases=['S03-UPHTTP-' + c.upper().replace('/', '-') for c in (left, right)],
                                     operands=keys, traces=[a, b], decisions=outcomes, non_target_proof=proof)

    def single(index, left, right, proof, mode='single'):
        add(index, [index], left, 'F', right, 'T', proof, mode)

    single(24, 'h1/valid', 'h2/valid', 'One connection. Only the negotiated HTTP ALPN changes.')
    for index, proto in ((35, 'h2'), (36, 'h1')):
        single(index, proto + '/empty', proto + '/valid',
               'First body poll in a single function entry. None ends the loop. The control has one data frame then one terminal None.',
               'first-poll')
    single(37, 'h1/trailers', 'h1/valid', 'One HTTP/1.1 frame in each case. Trailers versus DNS data.')
    for target, case, vector, proof in (
        (38, 'status', 'T--', 'Only status changes to 500. The DNS media type and absent content encoding are fixed immutable headers.'),
        (39, 'type', 'FT-', 'Status stays 200. Only the media type changes. Content encoding is absent in both cases.'),
        (40, 'gzip', 'FFT', 'Status and media type stay valid. Only gzip content encoding is added.'),
    ):
        add(target, [38, 39, 40], 'h2/valid', 'FFF', 'h2/' + case, vector, proof)
    single(41, 'h2/valid', 'h2/zero-length', 'One response header map, valid Content-Length versus zero.')
    add(42, [42, 43], 'h2/valid', 'FF', 'h2/zero-length', 'T-',
        'Both parsed lengths are at most 65535. Only zero fails the first comparison.')
    add(43, [42, 43], 'h1/valid', 'FF', 'h1/huge-length', 'FT',
        'Both parsed lengths are nonzero. Only 65536 exceeds the DNS limit.')
    add(44, [44, 45], 'h2/age0', 'FF', 'h2/age-empty', 'T-',
        'The nondigit predicate is false for both zero and empty text. The fresh iterator over empty immutable bytes satisfies all vacuously.')
    add(45, [44, 45], 'h2/age0', 'FF', 'h2/age-bad', 'FT',
        'Both Age strings are nonempty. Only 1x contains a nondigit.')
    single(46, 'h2/age0', 'h2/age-duplicate', 'The first Age is zero in both cases. Only one case has a second value.')
    single(47, 'h1/maximum-body', 'h1/oversized-body',
           'Select the final append in each case. Every call evaluates this singleton once. The control has no overflow. '
           'The sole true evaluation returns Err and prevents any later append. Frame counts and append entries are reconciled per trial.',
           'append')
    single(48, 'h2/valid', 'h2/empty', 'A complete 51-byte DNS answer versus an empty accumulated body.')
    return result
