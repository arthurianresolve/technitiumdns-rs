"""S03 controls for admission, empty dispatch and TLS connection state."""

from hashlib import sha256
from s03_stimuli import expected as matrix_expected
from s03_stream_stimuli import stream_inputs
from s03_upstream_stimuli import upstream_expected, upstream_inputs

CASES = tuple(f'{mode}/{case}' for mode in ('native', 'configured')
              for case in ('h2/available', 'h2/full', 'udp/query', 'udp/response')) + (
                  'tls/alpn', 'tls/none', 'tls/live', 'tls/stale')


def inputs(root):
    paths = ('tools/decision-coverage/s03_edges.py', 'tools/reference/s03_edge_cases.py')
    return {**stream_inputs(root), **upstream_inputs(root),
            **{p: sha256((root / p).read_bytes()).hexdigest() for p in paths}}


def expected(case):
    kind = case.split('/')[-1]
    if case.startswith('tls/'):
        first, second = upstream_expected('tls/reuse')['replies']
        replies = [first]
        if kind in ('live', 'stale'):
            replies += [second, first.replace('016107666f72', '016307666f72')]
        return dict(connections=2 if kind == 'stale' else 1, replies=replies,
                    alpn=None if kind == 'none' else 'dot')
    reply = matrix_expected('plain')[1]
    return {'available': [31, 200, reply], 'full': [33, 'reset', 7],
            'query': reply, 'response': 'silent'}[kind]
