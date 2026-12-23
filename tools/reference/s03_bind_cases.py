"""Synthetic listener bind failures and independent process expectations."""

from hashlib import sha256
from s03_stimuli import expected as dns_expected


CASES = ('ephemeral/recovered', 'fixed/collision', 'ephemeral/denied', 'ephemeral/exhausted')


def inputs(root):
    paths = ('tools/decision-coverage/s03_bind.py', 'tools/reference/s03_bind_cases.py',
             'tools/decision-coverage/s03_matrix.py', 'tools/reference/s03_stimuli.py',
             'tools/decision-coverage/s03_daemon_loopback_policy.py')
    return {p: sha256((root / p).read_bytes()).hexdigest() for p in paths}


def fault(case):
    return 'bind:error=' + ('EACCES' if case.endswith('/denied') else 'EADDRINUSE') + ':when=' + (
        '3+2' if case.endswith('/exhausted') else '3')


def expected(case):
    recovered = case.endswith('/recovered')
    denied = case.endswith('/denied')
    count = 16 if case.endswith('/exhausted') else 1
    port = 54053 if case.startswith('fixed/') else 0
    errors = ['EACCES' if denied else 'EADDRINUSE'] * count + ([None] if recovered else [])
    return dict(injection=fault(case), requested_port=port,
                attempts=[dict(tcp_port=port, udp_matches_tcp=True, error=error) for error in errors],
                admin_ready=recovered, dns_ready=recovered, exit=0 if recovered else 1,
                stderr='' if recovered else 'tdnsd: ' + ('Permission denied (os error 13)' if denied else
                                                        'Address already in use (os error 98)'),
                client={proto: dns_expected('plain')[1] for proto in ('udp', 'tcp')} if recovered else None)
