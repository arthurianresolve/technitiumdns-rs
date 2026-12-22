"""Independent expectations for S03 listener admission and startup inputs."""

import hashlib

from s03_stimuli import expected
from s03_stream_stimuli import stream_inputs


TRANSPORTS = ('tcp', 'proxy-tcp', 'dot', 'doh2', 'doq', 'udp')
GUARDS = ('hybrid', 'v4', 'v6', 'tls', 'https', 'quic')
CASES = (
    *(f'{mode}/{transport}/{limit}' for mode in ('native', 'configured')
      for transport in TRANSPORTS for limit in ('one', 'two')),
    *(f'{mode}/h3/{kind}' for mode in ('native', 'configured') for kind in ('empty', 'post')),
    *(f'start/{guard}/{count}' for guard in GUARDS for count in ('one', 'two')),
    'destination/udp/unicast', 'destination/udp/multicast',
)


def admission_inputs(root):
    paths = ('tools/decision-coverage/s03_admission.py', 'tools/reference/s03_admission_stimuli.py')
    return {**stream_inputs(root), **{path: hashlib.sha256((root / path).read_bytes()).hexdigest()
                                     for path in paths}}


def admission_expected(case):
    mode, transport, variant = case.split('/')
    if mode == 'start':
        if transport in ('hybrid', 'v4', 'v6') and variant == 'two':
            return [2, 'usage']
        return [0, 'ready']
    if mode == 'destination':
        return 'silent' if variant == 'multicast' else expected('plain')[1]
    if transport == 'h3':
        return ['h3', 400, ''] if variant == 'empty' else ['h3', 200, expected('plain')[1]]
    if transport == 'udp':
        return ['held', 'silent' if variant == 'one' else expected('native-rd0')[1]]
    if transport == 'doq':
        return 'refused' if variant == 'one' else 'connected'
    return 'closed' if variant == 'one' else 'open'
