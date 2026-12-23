"""S03 synthetic socket failures and independent observable expectations."""

from hashlib import sha256
from s03_listener_stimuli import TCP
from s03_stimuli import expected as matrix_expected
from s03_stream_stimuli import stream_inputs

MODES = ('native', 'configured')
CASES = tuple(f'{mode}/{transport}/{case}' for mode in MODES for transport in (*TCP, 'udp')
              for case in (('open', 'truncated', 'receive-error', 'short', 'blocked', 'send-error')
                           if transport == 'udp' else ('open', 'local', 'nodelay', 'temporary', 'fatal', 'hold', 'release')))
CASES += tuple(f'configured/{transport}/{kind}' for transport in ('tcp', 'proxy-tcp')
               for kind in ('write', 'zero'))
CASES += ('configured/udp/available', 'configured/udp/full')


def inputs(root):
    paths = ('tools/decision-coverage/s03_socket_faults.py', 'tools/reference/s03_socket_cases.py')
    return {**stream_inputs(root), **{p: sha256((root / p).read_bytes()).hexdigest() for p in paths}}


def fault(case):
    _, transport, variant = case.split('/')
    return {
        'open': None, 'truncated': None, 'write': None, 'available': None, 'full': None,
        'zero': 'writev:retval=0:when=1',
        'hold': 'accept4:delay_exit=250ms:when=3',
        'release': 'accept4:delay_exit=250ms:when=3',
        'local': 'getsockname:error=EIO:when=' + ('6' if transport == 'tcp' else '3'),
        'nodelay': 'setsockopt:error=ENOBUFS:when=3',
        'temporary': 'accept4:error=EMFILE:when=1',
        'fatal': 'accept4:error=EIO:when=1',
        'receive-error': 'recvmsg:error=EIO:when=1',
        'short': 'sendmsg:retval=1:when=1',
        'blocked': 'sendmsg:error=EAGAIN:when=1',
        'send-error': 'sendmsg:error=EIO:when=1',
    }[variant]


def expected(case):
    _, transport, variant = case.split('/')
    fatal = variant in ('fatal', 'receive-error')
    stderr = 'tdnsd: Input/output error (os error 5)' if fatal else ''
    if variant == 'temporary':
        stderr = 'DNS TCP accept backoff 1: Too many open files (os error 24)'
    if variant in ('available', 'full'):
        client = ['held', matrix_expected('native-rd0')[1] if variant == 'available' else 'silent']
        sends = 0
    elif transport == 'udp':
        client = matrix_expected('plain')[1] if variant == 'open' else 'silent'
        sends = int(variant in ('open', 'short', 'blocked', 'send-error'))
    else:
        client = 'pending' if variant in ('open', 'temporary', 'release') else 'closed'
        sends = 0
    if variant == 'write':
        client = matrix_expected('plain')[1]
    return dict(injection=fault(case), client=client, exit=int(fatal), stderr=stderr, sends=sends)
