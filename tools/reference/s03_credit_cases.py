"""Client outcomes at QUIC stream credit and HTTP/3 request boundaries."""

from hashlib import sha256
from s03_stimuli import expected as matrix_expected
from s03_stream_stimuli import stream_inputs

CASES = tuple(f'{mode}/{transport}/{case}' for mode in ('native', 'configured')
              for transport in ('doq', 'h3')
              for case in (('good', 'blocked') if transport == 'doq' else
                           ('good', 'blocked', 'body', 'empty', 'incomplete', 'no-uni')))


def inputs(root):
    paths = ('tools/decision-coverage/s03_credit.py', 'tools/reference/s03_credit_cases.py')
    return {**stream_inputs(root), **{p: sha256((root / p).read_bytes()).hexdigest() for p in paths}}


def expected(case):
    _, transport, kind = case.split('/')
    wire = matrix_expected('plain')[1]
    if transport == 'doq':
        return ['reset', 1] if kind == 'blocked' else ['doq', '001e0000' + wire[4:]]
    return {'good': ['h3', 200, wire], 'empty': ['h3', 200, wire], 'body': ['h3', 400, ''],
            'incomplete': ['close', 0x106, 'received incomplete frame'], 'no-uni': ['close', 0, ''],
            'blocked': ['reset', 0x10c]}[kind]
