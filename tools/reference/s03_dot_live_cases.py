"""Independent expectations for bounded DoT idle and age reaper runs."""

from hashlib import sha256
from s03_lease_cases import expected as lease_expected, inputs as lease_inputs


CASES = ('idle', 'renew', 'age')


def inputs(root):
    paths = ('tools/decision-coverage/s03_dot_live.py', 'tools/reference/s03_dot_live_cases.py')
    return {**lease_inputs(root), **{p: sha256((root / p).read_bytes()).hexdigest() for p in paths}}


def expected(case):
    return lease_expected('tls/' + case)
