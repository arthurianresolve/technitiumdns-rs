"""Validate HTTP ingress evidence and attribute its supplementary decisions."""

from compare_policy_lists import require
import s03_http_cases as http
from s03_transport_trials import validate as validate_trials


def validate(root, base, extensions, report, reports, linked):
    require(report['h2'] == '4.3.0' and report['aioquic'] == '1.3.0', 'S03 HTTP peer versions differ')
    return validate_trials(root, base, extensions, report, reports, linked, http, 'HTTP')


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

    # These singleton decisions have several evaluations. Reconcile all the
    # loop exits before selecting the first write or final drain invocation.
    for trial in report['trials']:
        for case in ('h2/get', 'h2/post'):
            row = trial[case]['extensions']
            require(row.get('17.0') == [1, 1, 1] and row.get('18.0') == [1, 0, 1]
                    and row.get('19.0') == [0, 1, 1], 'HTTP/2 drain invocation differs')
        for case in ('h3/get', 'h3/post'):
            row = trial[case]['extensions']
            require(row.get('20.0') == [3, 4, 7] and row.get('21.0') == [5, 3, 7]
                    and row.get('22.0') == [0, 5, 7] and row.get('23.0') == [0, 3, 3],
                    'HTTP/3 pending-frame drain invocation differs')
    for key, proto, proof in (
        ('17.0', 'h2', 'Select the terminal false loop check in GET and the first true check in POST. '
         'Each writer has one entry, one granted capacity result and one successful send. '
         'Its sole false check ends the loop after its sole nonempty chunk drains.'),
        ('20.0', 'h3', 'Select the first pending-free poll in GET and the first pending-frame flush in POST. '
         'Each request stream starts with pending None. Three send_data calls queue three frames; '
         'all three pending polls drain successfully, with one terminal inner-loop check apiece. '
         'The four pending-free and three pending-frame polls account for all seven entries.'),
        ('21.0', 'h3', 'Select the final false inner-loop check of the last drained GET frame and the true '
         'check preceding the first successful POST write. Each of three pending-frame polls has one '
         'terminal false check. Five true checks reconcile to five successful nonzero writes. '
         'No pending-frame poll exits early and no queued frame overlaps another.'),
    ):
        result[key] = dict(cases=['S03-HTTP-' + c.upper().replace('/', '-') for c in (proto + '/get', proto + '/post')],
                           operands=[key], traces=['F', 'T'], decisions=[False, True], non_target_proof=proof)
    return result
