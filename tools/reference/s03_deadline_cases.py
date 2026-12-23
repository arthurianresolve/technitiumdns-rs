"""S03 upstream deadline stimuli and independent wire and work expectations."""

from hashlib import sha256
from s03_upstream_stimuli import questions, upstream_expected, upstream_inputs

# Delay the return from an already successful I/O operation beyond the
# resolver's four-second budget. The ingress deadline stays at 8.5 seconds.
DELAYS = {
    'udp': ('recvfrom', 3),
    'tcp': ('recvfrom', 3),
    'handshake': ('getsockopt', 1),
    'tls': ('recvfrom', 5),
    'https': ('recvfrom', 4),
    'doq': ('recvmmsg', 5),
}
CASES = tuple(f'{proto}/{kind}' for proto in DELAYS for kind in ('ready', 'expired'))
QUESTION = next(questions('default'))
OPT = bytes.fromhex('00002904d000000000')
ECS = bytes.fromhex('000b0008000700011800c00002')
QUERY = QUESTION[:11] + b'\1' + QUESTION[12:] + OPT + ECS


def inputs(root):
    paths = ('tools/decision-coverage/s03_deadlines.py', 'tools/reference/s03_deadline_cases.py')
    return {**upstream_inputs(root), **{p: sha256((root / p).read_bytes()).hexdigest() for p in paths}}


def delay(case):
    proto, kind = case.split('/')
    call, index = DELAYS[proto]
    return f'{call}:delay_exit=4300ms:when={index}' if kind == 'expired' else None


def expected(case):
    proto, kind = case.split('/')
    expired = kind == 'expired'
    answer = bytes.fromhex(upstream_expected('tls/' + ('wrong' if expired else 'default'))['replies'][0])
    reply = answer[:11] + b'\1' + answer[12:] + OPT + (b'\0\0' if expired else ECS)
    if proto == 'handshake':
        requests = [] if expired else ['tls/ecs']
    elif proto == 'tcp':
        requests = ['udp/ecs'] if expired else ['udp/ecs', 'tcp/ecs']
    else:
        requests = [proto + '/ecs'] if expired else [proto + '/ecs', proto + '/plain']
    return dict(delay=delay(case), requests=requests, reply=reply.hex())
