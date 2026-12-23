"""Independent DNS and connection expectations for S03 lease boundary cases."""

from hashlib import sha256
from s03_upstream_stimuli import upstream_expected, upstream_inputs

CASES = tuple(f'{p}/{v}' for p in ('tls', 'https') for v in ('age', 'idle', 'renew', 'full', 'evict'))


def inputs(root):
    paths = ('tools/decision-coverage/s03_leases.py', 'tools/reference/s03_lease_cases.py')
    return {**upstream_inputs(root), **{p: sha256((root / p).read_bytes()).hexdigest() for p in paths}}


def expected(case):
    proto, kind = case.split('/')
    answer = bytes.fromhex(upstream_expected(proto + '/default')['replies'][0])
    count = dict(age=9, idle=1, renew=2, full=16, evict=17)[kind]
    replies = [(answer[:13] + bytes([ord('a') + i]) + answer[14:]).hex() for i in range(count)]
    return dict(connections=count if kind in ('full', 'evict') else 1, replies=replies,
                closed=[0] if kind in ('idle', 'age', 'evict') else [])
