"""Independent expectations for S03 listener resource limits."""

import hashlib

from s03_stimuli import expected
from s03_stream_stimuli import stream_inputs


TCP = ('tcp', 'proxy-tcp', 'doh2', 'dot')
CASES = tuple(f'{mode}/{transport}/{case}' for mode in ('native', 'configured')
              for transport in TCP
              for case in ('first', 'fourth',
                           *(('open', 'untrusted') if transport == 'proxy-tcp' else ()),
                           *(('empty', 'reply', 'blocked') if transport == 'doh2' else ())))


def listener_inputs(root):
    paths = ('tools/decision-coverage/s03_listener_limits.py', 'tools/reference/s03_listener_stimuli.py')
    return {**stream_inputs(root), **{path: hashlib.sha256((root / path).read_bytes()).hexdigest()
                                     for path in paths}}


def listener_expected(case):
    variant = case.split('/')[-1]
    return {'first': [1], 'fourth': [1, 2, 4], 'open': 'pending', 'untrusted': 'eof',
            'empty': ['settings'], 'reply': [200, expected('plain')[1]], 'blocked': [200, 'cancel']}[variant]
