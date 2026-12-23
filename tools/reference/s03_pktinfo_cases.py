"""Q045 D07. Keep the multicast input false on both paths."""

from hashlib import sha256
from s03_stimuli import expected as matrix_expected, inputs as matrix_inputs


CASES = ('loopback', 'unspecified')


def inputs(root):
    paths = ('tools/decision-coverage/s03_pktinfo.py', 'tools/decision-coverage/s03_pktinfo.c',
             'tools/reference/s03_pktinfo_cases.py')
    return {**matrix_inputs(root), **{p: sha256((root / p).read_bytes()).hexdigest() for p in paths}}


def expected(case):
    destination = {'loopback': '127.0.0.1', 'unspecified': '0.0.0.0'}[case]
    return dict(packet_info=[f'lo IP_PKTINFO 127.0.0.1 -> {destination}'],
                replies=[matrix_expected('wild')[1]] if case == 'loopback' else [])
